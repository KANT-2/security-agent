from collections import Counter
from collections.abc import Iterable, Sequence

from agent.notify import Notification
from agent.results import (
    FINDING_UNIT,
    Finding,
    FixStatus,
    ServerReport,
    Status,
    Unknown,
    cut_lines,
    exposure_totals,
    finding_rank,
    finding_totals,
    fixable_groups,
    one_line,
    severity_totals,
)

# The most lines one part of an alert lists. The rest is counted, so the first scan of many
# servers still makes a message that mail and Slack show whole.
MOST_LINES = 50
# The most characters of one line, so a server cannot fill the message with one long name (SEC-06).
LONGEST_LINE = 1_000


def build_alert(new_reports: Iterable[ServerReport]) -> Notification | None:
    """Summarize new results in one notification, or return None if there are none.

    Malicious packages come first (VUL-05). Mention servers that could not be checked (OPS-01).
    The findings are counted first, before any list is cut, and fixable ones are grouped by
    package and fixed version; vulnerabilities are listed most urgent first, then by text, so a
    cut list never hides what can be fixed (finding_counts, 2026-12-22). A cut list has lines of
    every server, not only of the one with the most.
    The reports hold only what is new (ReportStore.only_new). A check that is now OK is not told:
    what was fixed leaves the list (VUL-06). Everything comes from code, never from a model
    (AGT-03), and no address is in it: servers are named by their registered names (SEC-04). Each
    result is one line, whatever a server named its packages and files (SEC-06).
    """
    reports = sorted(new_reports, key=lambda report: report.server)
    findings = [finding for report in reports for finding in report.findings]
    malicious = sorted(_finding(finding) for finding in findings if finding.malicious)
    vulnerable = [
        line
        for _, line in sorted(
            (finding_rank(finding), _finding(finding))
            for finding in findings
            if not finding.malicious
        )
    ]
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
    # The groups are told when they are shorter than the fixable findings they count.
    groups = fixable_groups(findings)
    fixable = sum(1 for f in findings if not f.malicious and f.fix is FixStatus.AVAILABLE)
    parts = [
        (f"Malicious packages ({len(malicious)})", malicious, ""),
        (
            "Fix available, by package and fixed version, most first",
            groups if len(groups) < fixable else [],
            "groups",
        ),
        (f"New vulnerabilities ({len(vulnerable)}), most urgent first", vulnerable, ""),
        (f"Checks ({len(checks)})", checks, ""),
        (f"Could not check ({len(unchecked)})", unchecked, ""),
    ]
    told = [(heading, lines, what) for heading, lines, what in parts if lines]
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
    body = "\n\n".join(f"{heading}:\n{_listed(lines, what)}" for heading, lines, what in told)
    if findings:
        totals = ", ".join(f"{kind}: {count}" for kind, count in finding_totals(findings))
        rated = ", ".join(f"{name}: {count}" for name, count in severity_totals(findings))
        severity = f"\nSeverity: {rated}" if rated else ""
        used = ", ".join(f"{name}: {count}" for name, count in exposure_totals(findings))
        severity += f"\nModules and services they are in: {used}" if used else ""
        body = f"Findings: {len(findings)}, {FINDING_UNIT} ({totals}){severity}\n\n{body}"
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
    severity = f", {finding.severity_text}" if finding.severity else ""
    exposure = f", {finding.exposure.text}" if finding.exposure else ""
    line = (
        f"{finding.server}: {finding.ecosystem}/{finding.package} {finding.version}"
        f"{place} ({finding.advisory_id}{severity}{exposure})"
    )
    if finding.malicious:
        return line
    if finding.fix is FixStatus.AVAILABLE:
        fixed = f" in {finding.fixed_version}" if finding.fixed_version else ", version not given"
        return f"{line}, fixed{fixed}"
    if finding.fix is FixStatus.UBUNTU_PRO_ONLY:
        return f"{line}, fixed in Ubuntu Pro only"
    if finding.fix is FixStatus.UPSTREAM:
        version = f" in {finding.fixed_version}" if finding.fixed_version else ""
        return f"{line}, fixed upstream{version}"
    if finding.fix is FixStatus.NO_RANGE:
        return f"{line}, no fix known: NVD gives no version range"
    return f"{line}, no fix yet"


def _unknown(server: str, unknown: Unknown, what: str = "") -> str:
    # The subject is the server's name or a part of it, never its address (SEC-04).
    subject = what or (unknown.subject if unknown.subject != server else "")
    line = f"{server}: {subject + ' ' if subject else ''}{unknown.reason}"
    return f"{line} ({unknown.detail})" if unknown.detail else line


def _shared(lines: Sequence[str]) -> list[str]:
    """The lines, those to list first when there are more than MOST_LINES: a line of each server,
    then a second of each, and so on, so one server cannot push the others out (SEC-06). Each part
    keeps the order it had. Every line starts with its server's name and a colon.
    """
    if len(lines) <= MOST_LINES:
        return list(lines)
    turns: Counter[str] = Counter()
    ranked = []
    for place, line in enumerate(lines):
        server = line.partition(":")[0]
        ranked.append((turns[server], place))
        turns[server] += 1
    first = {place for _, place in sorted(ranked)[:MOST_LINES]}
    told = [line for place, line in enumerate(lines) if place in first]
    return told + [line for place, line in enumerate(lines) if place not in first]


def _listed(lines: Sequence[str], what: str = "") -> str:
    return "\n".join(
        f"- {one_line(line, LONGEST_LINE)}"
        for line in cut_lines(lines if what else _shared(lines), MOST_LINES, what)
    )
