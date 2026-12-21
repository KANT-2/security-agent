from collections.abc import Iterable, Sequence

from agent.notify import Notification
from agent.results import Finding, FixStatus, ServerReport, Status, Unknown, one_line

# The most lines one part of an alert lists. The rest is counted, so the first scan of many
# servers still makes a message that mail and Slack show whole.
MOST_LINES = 50
# The most characters of one line, so a server cannot fill the message with one long name (SEC-06).
LONGEST_LINE = 1_000


def build_alert(new_reports: Iterable[ServerReport]) -> Notification | None:
    """Summarize new results in one notification, or return None if there are none.

    Malicious packages come first (VUL-05). Mention servers that could not be checked (OPS-01).
    The reports hold only what is new (ReportStore.only_new). A check that is now OK is not told:
    what was fixed leaves the list (VUL-06). Everything comes from code, never from a model
    (AGT-03), and no address is in it: servers are named by their registered names (SEC-04). Each
    result is one line, whatever a server named its packages and files (SEC-06).
    """
    reports = sorted(new_reports, key=lambda report: report.server)
    findings = [finding for report in reports for finding in report.findings]
    malicious = [_finding(finding) for finding in findings if finding.malicious]
    vulnerable = [_finding(finding) for finding in findings if not finding.malicious]
    checks = [
        f"{result.server}: {result.check}@{result.version} vulnerable"
        + (f" ({result.detail})" if result.detail else "")
        for report in reports
        for result in report.check_results
        if result.status is Status.VULNERABLE
    ]
    unchecked = [
        _unknown(report.server, unknown) for report in reports for unknown in report.unknowns
    ] + [
        _unknown(result.server, result.unknown, f"{result.check}@{result.version}")
        for report in reports
        for result in report.check_results
        if result.status is Status.UNKNOWN and result.unknown is not None
    ]
    parts = [
        ("Malicious packages", malicious),
        ("New vulnerabilities", vulnerable),
        ("Checks", checks),
        ("Could not check", unchecked),
    ]
    told = [(heading, lines) for heading, lines in parts if lines]
    if not told:
        return None
    servers = {
        report.server
        for report in reports
        if report.unknowns
        or report.findings
        or any(result.status is not Status.OK for result in report.check_results)
    }
    count = f"{len(servers)} server{'' if len(servers) == 1 else 's'}"
    if malicious:
        title = f"Malicious packages found: {count}"
    elif vulnerable or checks:
        title = f"New vulnerabilities: {count}"
    else:
        title = f"Could not check: {count}"
    body = "\n\n".join(f"{heading}:\n{_listed(lines)}" for heading, lines in told)
    return Notification(title, body)


def told_reports(new_reports: Iterable[ServerReport]) -> list[ServerReport]:
    """The reports as build_alert tells them: without checks that are OK, and without servers
    that have nothing left to tell. Sorted by server.
    """
    told = []
    for report in sorted(new_reports, key=lambda report: report.server):
        results = tuple(r for r in report.check_results if r.status is not Status.OK)
        if report.findings or results or report.unknowns:
            told.append(
                ServerReport(
                    report.server,
                    report.findings,
                    results,
                    report.unknowns,
                    report.collected_at,
                )
            )
    return told


def _finding(finding: Finding) -> str:
    place = f" in {finding.location}" if finding.location else ""
    line = (
        f"{finding.server}: {finding.ecosystem}/{finding.package} {finding.version}"
        f"{place} ({finding.advisory_id})"
    )
    if finding.malicious:
        return line
    if finding.fix is FixStatus.AVAILABLE and finding.fixed_version:
        return f"{line}, fixed in {finding.fixed_version}"
    if finding.fix is FixStatus.UBUNTU_PRO_ONLY:
        return f"{line}, fixed in Ubuntu Pro only"
    if finding.fix is FixStatus.UPSTREAM and finding.fixed_version:
        return f"{line}, fixed upstream in {finding.fixed_version}"
    if finding.fix is FixStatus.NO_RANGE:
        return f"{line}, no fix known: NVD gives no version range"
    return f"{line}, no fix yet"


def _unknown(server: str, unknown: Unknown, what: str = "") -> str:
    # The subject is the server's name or a part of it, never its address (SEC-04).
    subject = what or (unknown.subject if unknown.subject != server else "")
    line = f"{server}: {subject + ' ' if subject else ''}{unknown.reason}"
    return f"{line} ({unknown.detail})" if unknown.detail else line


def _listed(lines: Sequence[str]) -> str:
    shown = [f"- {one_line(line, LONGEST_LINE)}" for line in lines[:MOST_LINES]]
    if len(lines) > MOST_LINES:
        shown.append(f"- and {len(lines) - MOST_LINES} more")
    return "\n".join(shown)
