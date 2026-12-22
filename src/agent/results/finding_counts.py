"""How findings are counted and put in order, the same in alerts and in summaries (WEB-02).

A list that is cut must not hide what matters most: the first scheduled scan of 2026-12-22 cut
298 fixable findings behind 1,526 without a fix that came first by text, and the summary said
none were fixable. So the totals are counted before any list is cut, fixable findings are also
grouped by package and fixed version, and lists put the most urgent first.
"""

from collections import Counter
from collections.abc import Iterable, Sequence

from agent.results.exposure import exposure_rank
from agent.results.finding import Finding
from agent.results.fix_status import FixStatus
from agent.results.severity import Severity, severity_rank

MALICIOUS = "malicious packages"
FIX_KINDS = {
    FixStatus.AVAILABLE: "fix available",
    FixStatus.UBUNTU_PRO_ONLY: "fixed in Ubuntu Pro only",
    FixStatus.UPSTREAM: "fixed upstream, maybe not in the repository yet",
    FixStatus.NONE: "no fix yet",
    FixStatus.NO_RANGE: "no fix known (NVD gives no version range)",
}
# Given even at 0, so a reader can tell there are none.
ALWAYS = (MALICIOUS, FIX_KINDS[FixStatus.AVAILABLE])
# The order of a list of findings: no fix and no known range share the last place.
RANKS = {
    FixStatus.AVAILABLE: 1,
    FixStatus.UBUNTU_PRO_ONLY: 2,
    FixStatus.UPSTREAM: 3,
    FixStatus.NONE: 4,
    FixStatus.NO_RANGE: 4,
}
FINDING_UNIT = "one for each vulnerable package in each place on each server"
CUT_NOTE = "not shown; the totals above count them"


def finding_rank(finding: Finding) -> int:
    """Where a finding goes in a list: malicious packages first, then by how it can be fixed, then
    by severity (#39), then by whether what it is in runs on the server (#99)."""
    if finding.malicious:
        return 0
    place = RANKS[finding.fix] * 10 + severity_rank(finding.severity)
    return place * 10 + exposure_rank(finding.exposure)


def finding_totals(findings: Iterable[Finding]) -> list[tuple[str, int]]:
    """How many findings of each kind, most urgent first. Kinds with none are left out, but for
    malicious packages and fixes available.
    """
    counted = Counter(MALICIOUS if f.malicious else FIX_KINDS[f.fix] for f in findings)
    return [
        (kind, counted[kind])
        for kind in (MALICIOUS, *FIX_KINDS.values())
        if counted[kind] or kind in ALWAYS
    ]


def severity_totals(findings: Iterable[Finding]) -> list[tuple[str, int]]:
    """How many vulnerabilities of each severity, critical first, and how many are not rated.

    Empty when none is rated. Malicious packages have no severity and are not counted.
    """
    counted = Counter(f.severity for f in findings if not f.malicious)
    if not any(counted[severity] for severity in Severity):
        return []
    totals = [(str(severity), counted[severity]) for severity in reversed(Severity)]
    totals.append(("not rated", counted[None]))
    return [(name, count) for name, count in totals if count]


def exposure_totals(findings: Iterable[Finding]) -> list[tuple[str, int]]:
    """How many vulnerabilities are in what runs on their server, in what does not, and not known.

    Empty when it is known of none (#99).
    """
    counted = Counter(
        None if f.exposure is None else f.exposure.kind.in_use for f in findings if not f.malicious
    )
    if not counted[True] and not counted[False]:
        return []
    names = {True: "in use", False: "not in use now", None: "not known"}
    return [(names[key], counted[key]) for key in names if counted[key]]


def fixable_groups(findings: Iterable[Finding]) -> list[str]:
    """The fixable findings by package and fixed version, most first and then by text.

    Counted in findings, as finding_totals counts, with how many servers have them. Servers are
    counted, not named.
    """
    counted: Counter[tuple[str, str]] = Counter()
    servers: dict[tuple[str, str], set[str]] = {}
    for finding in findings:
        if finding.malicious or finding.fix is not FixStatus.AVAILABLE:
            continue
        group = (f"{finding.ecosystem}/{finding.package}", finding.fixed_version or "")
        counted[group] += 1
        servers.setdefault(group, set()).add(finding.server)
    lines = []
    for (package, fixed), count in sorted(counted.items(), key=lambda item: (-item[1], item[0])):
        number = f"{count} finding{'' if count == 1 else 's'}"
        fix = f"fixed in {fixed}" if fixed else "with a fix, version not given"
        lines.append(f"{package}: {number} {fix} (servers: {len(servers[package, fixed])})")
    return lines


def cut_lines(lines: Sequence[str], most: int, what: str = "") -> list[str]:
    """The first `most` lines, and one that says how many more there are and that they count."""
    if len(lines) <= most:
        return list(lines)
    more = f"{len(lines) - most} more {what}".rstrip()
    return [*lines[:most], f"and {more}, {CUT_NOTE}"]
