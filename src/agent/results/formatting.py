from collections import defaultdict
from datetime import UTC

from agent.results.check_result import CheckResult
from agent.results.exposure import exposure_rank
from agent.results.finding import Finding
from agent.results.fix_status import FixStatus
from agent.results.plain_text import one_line
from agent.results.server_report import ServerReport
from agent.results.severity import severity_rank
from agent.results.status import Status
from agent.results.suppressed_result import SuppressedResult
from agent.results.unknown import Unknown

# What NVD's findings say besides OSV's (#108).
NVD_NOTE = "CVEs that NVD gives no product data for are not found."
NOT_IN_REPOSITORY = "which the repository may not have yet"
NO_RANGE = "NVD gives no version range, so every version is taken as affected"
# In place of a status, when a check was run by itself.
ONLY_CHECKS = "only this check was run, so this is not a verdict on the server"
# After the fix, by exposure_rank.
IN_USE = (
    ", in a module or service that runs",
    "",
    ", in a module or service that does not run now",
)
SUPPRESSED = "Suppressed by an administrator, still vulnerable:"


def format_report(report: ServerReport) -> str:
    """Render a report as text for the command line, alerts and the model.

    Malicious packages come first (VUL-05). Every unknown is listed with its reason (CHK-04), and
    then the software nothing here can check (CHK-07). Show when the snapshot was collected, and
    the version of each check. Each line stays one line, whatever a server named its files (SEC-06).
    Packages matched against NVD get one note on what NVD misses (#108). A check run by itself is
    not told as the status of the server (CHK-04). What an administrator suppressed is listed
    apart from the rest, and counts for the status all the same (AGT-04).
    """
    if report.collected_at is None:
        taken = "no snapshot"
    else:
        taken = f"snapshot taken {report.collected_at.astimezone(UTC):%Y-%m-%d %H:%M} UTC"
    status = ONLY_CHECKS if report.only_checks else report.status
    lines = [f"{report.server}: {status} ({taken})"]
    shown = [finding for finding in report.findings if not _is_suppressed(finding, report)]
    malicious = [finding for finding in shown if finding.malicious]
    vulnerable = [finding for finding in shown if not finding.malicious]
    if malicious:
        lines += ["", "Malicious packages:"]
        lines += [f"  {_package(group[0])}: {_ids(group)}" for group in _by_package(malicious)]
    if vulnerable:
        lines += ["", "Vulnerable packages:"]
        for group in _by_package(vulnerable):
            lines.append(f"  {_package(group[0])}")
            lines += [f"    {fix}: {_ids(findings)}" for fix, findings in _by_fix(group)]
    known = [
        result
        for result in report.check_results
        if result.status is not Status.UNKNOWN and not _is_suppressed(result, report)
    ]
    if known:
        lines += ["", "Checks:"]
        lines += [f"  {_check(result)}: {_verdict(result)}" for result in _sorted(known)]
    unknowns = [_unknown(unknown) for unknown in report.unknowns]
    unknowns += [
        f"check {_check(result)}: {_unknown_reason(result.unknown)}"
        for result in _sorted(report.check_results)
        if result.status is Status.UNKNOWN
    ]
    if unknowns:
        lines += ["", "Could not check:"]
        lines += [f"  {line}" for line in unknowns]
    hidden = [(each, _covered(each, report)) for each in report.suppressed]
    if any(covered for _, covered in hidden):
        lines += ["", SUPPRESSED]
        for suppressed, covered in hidden:
            if covered:
                lines.append(f"  {_suppression(suppressed)}")
                lines += [f"    {line}" for line in covered]
    if report.nvd_checked:
        lines += ["", f"Checked against NVD: {', '.join(report.nvd_checked)}"]
        lines.append(f"  {NVD_NOTE}")
    if report.not_covered:
        lines += ["", "Not checked:"]
        lines += [f"  {_not_covered(item)}" for item in report.not_covered]
    return "\n".join(one_line(line) for line in lines)


def _is_suppressed(result: Finding | CheckResult, report: ServerReport) -> bool:
    return any(suppressed.covers(result) for suppressed in report.suppressed)


def _suppression(suppressed: SuppressedResult) -> str:
    until = f"until {suppressed.until.astimezone(UTC):%Y-%m-%d %H:%M} UTC"
    by = f", by {suppressed.suppressed_by}" if suppressed.suppressed_by else ""
    reason = f": {suppressed.reason}" if suppressed.reason else ""
    return f"{suppressed.kind} {suppressed.target} ({until}{by}){reason}"


def _covered(suppressed: SuppressedResult, report: ServerReport) -> list[str]:
    """What a suppression hides, a line for each package or check."""
    lines = []
    for group in _by_package([f for f in report.findings if suppressed.covers(f)]):
        mark = "malicious" if group[0].malicious else _by_fix(group)[0][0]
        lines.append(f"{_package(group[0])}: {mark}")
    checks = [result for result in report.check_results if suppressed.covers(result)]
    return lines + [f"{_check(result)}: {_verdict(result)}" for result in _sorted(checks)]


def _by_package(findings: list[Finding]) -> list[list[Finding]]:
    groups: dict[tuple[str, str, str, str], list[Finding]] = defaultdict(list)
    for finding in findings:
        key = (finding.ecosystem, finding.package, finding.version, finding.location or "")
        groups[key].append(finding)
    return [groups[key] for key in sorted(groups)]


def _by_fix(findings: list[Finding]) -> list[tuple[str, list[Finding]]]:
    """Those with the same fix, and of these those in what runs on the server first (#99)."""
    return [
        (f"{fix}{IN_USE[rank]}", [f for f in group if exposure_rank(f.exposure) == rank])
        for fix, group in _by_fix_alone(findings)
        for rank in sorted({exposure_rank(f.exposure) for f in group})
    ]


def _by_fix_alone(findings: list[Finding]) -> list[tuple[str, list[Finding]]]:
    """Fixed versions first, then fixes only Ubuntu Pro has, then fixes only upstream has, then
    what has no fix."""
    groups: dict[tuple[int, str], list[Finding]] = defaultdict(list)
    for finding in findings:
        if finding.fix is FixStatus.AVAILABLE:
            groups[(0, f"fixed in {finding.fixed_version}")].append(finding)
        elif finding.fix is FixStatus.UBUNTU_PRO_ONLY:
            groups[(1, f"fixed only in Ubuntu Pro, in {finding.fixed_version}")].append(finding)
        elif finding.fix is FixStatus.UPSTREAM:
            groups[(2, f"fixed upstream in {finding.fixed_version}, {NOT_IN_REPOSITORY}")].append(
                finding
            )
        elif finding.fix is FixStatus.NO_RANGE:
            groups[(3, f"no fix known: {NO_RANGE}")].append(finding)
        else:
            groups[(4, "no fix yet")].append(finding)
    return [(key[1], groups[key]) for key in sorted(groups)]


def _package(finding: Finding) -> str:
    where = f" in {finding.location}" if finding.location else ""
    return f"{finding.ecosystem} {finding.package} {finding.version}{where}"


def _ids(findings: list[Finding]) -> str:
    """Each once, most severe first, with its severity if the data rates it (#39)."""
    told = {(severity_rank(f.severity), f.advisory_id, f.severity_text) for f in findings}
    return ", ".join(f"{name} ({text})" if text else name for _, name, text in sorted(told))


def _sorted(results: tuple[CheckResult, ...] | list[CheckResult]) -> list[CheckResult]:
    return sorted(results, key=lambda result: (result.check, result.version))


def _check(result: CheckResult) -> str:
    return f"{result.check} (version {result.version})"


def _verdict(result: CheckResult) -> str:
    return f"{result.status}. {result.detail}" if result.detail else str(result.status)


def _not_covered(item: Unknown) -> str:
    return f"{item.subject}: {item.detail}" if item.detail else item.subject


def _unknown(unknown: Unknown) -> str:
    return f"{unknown.subject}: {_unknown_reason(unknown)}"


def _unknown_reason(unknown: Unknown | None) -> str:
    if unknown is None:
        return "unknown"
    return f"{unknown.reason} ({unknown.detail})" if unknown.detail else str(unknown.reason)
