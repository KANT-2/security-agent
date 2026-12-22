"""What is left to fix on one server, by package, for its remediation conversation (REM-01)."""

from collections import defaultdict
from collections.abc import Sequence
from functools import cmp_to_key

from agent.ecosystems import get_ecosystem
from agent.packages import is_kernel
from agent.remediation.impact import Impact
from agent.remediation.server_impact import ServerImpact
from agent.results import FixStatus, Unknown, highest_severity, severity_rank

# The most packages listed at once. The others are counted, and found with a search.
MOST_LISTED = 30

_Found = tuple[Impact, ServerImpact]


def format_fixes(
    server: str, impacts: Sequence[Impact], unsettled: Unknown | None, search: str = ""
) -> str:
    """The packages to fix, those with a fix and the worst first, each with the vulnerability
    whose fix is the newest: its runbook upgrades past the package's other fixes too.

    `search` keeps the packages and vulnerabilities whose name has it; "kernel" keeps kernels
    whatever their package is called. What was suppressed is counted only. Made by code (AGT-03).
    """
    wanted = search.strip().lower()
    groups: dict[tuple[str, str, str, str | None], list[_Found]] = defaultdict(list)
    suppressed = 0
    for impact in impacts:
        for found in impact.servers:
            if found.server != server or not _matches(impact, found, wanted):
                continue
            if found.suppressed:
                suppressed += 1
                continue
            place = (found.ecosystem, found.package, found.version, found.location)
            groups[place].append((impact, found))
    lines = [f"To fix on {server}" + (f", matching {search.strip()!r}" if wanted else "") + ":"]
    ordered = sorted(groups.values(), key=_urgency)
    lines += [f"- {_line(group)}" for group in ordered[:MOST_LISTED]]
    if not ordered:
        lines.append("- nothing found" + (" with that name" if wanted else ""))
    if len(ordered) > MOST_LISTED:
        lines.append(f"- and {len(ordered) - MOST_LISTED} more packages: search by name")
    if suppressed:
        lines.append(f"An administrator suppressed {suppressed} more.")
    if unsettled is not None:
        lines.append(
            f"This may not be all: the server was not judged in full ({unsettled.reason})."
            " Scan it to know."
        )
    return "\n".join(lines)


def _matches(impact: Impact, found: ServerImpact, wanted: str) -> bool:
    if not wanted or (wanted == "kernel" and is_kernel(found.package)):
        return True
    return any(wanted in name.lower() for name in (found.package, impact.advisory_id))


def _urgency(group: list[_Found]) -> tuple[bool, bool, int, str]:
    worst = highest_severity(found.severity for _, found in group)
    return (
        not any(impact.malicious for impact, _ in group),
        not any(found.fix is FixStatus.AVAILABLE for _, found in group),
        severity_rank(worst),
        group[0][1].package,
    )


def _line(group: list[_Found]) -> str:
    first = group[0][1]
    kernel = " (the kernel)" if is_kernel(first.package) else ""
    place = f" in {first.location}" if first.location else ""
    worst = highest_severity(found.severity for _, found in group)
    count = f"{len(group)} vulnerabilities, worst {worst or 'not rated'}"
    text = f"{first.package}{kernel} {first.version}{place}: {count}"
    if malicious := [impact for impact, _ in group if impact.malicious]:
        return f"{text}; a malicious package, to remove: {malicious[0].advisory_id}"
    fixable = [each for each in group if each[1].fix is FixStatus.AVAILABLE]
    if not fixable:
        return f"{text}; no fix to install yet, such as {group[0][0].advisory_id}"
    impact, newest = max(fixable, key=lambda each: _version_key(first.ecosystem, each[1]))
    return (
        f"{text}; {len(fixable)} fixed by {newest.fixed_version}, runbook {impact.advisory_id};"
        f" afterwards: {newest.restart}"
    )


def _version_key(ecosystem: str, found: ServerImpact) -> object:
    try:
        compare = get_ecosystem(ecosystem).compare
    except ValueError:  # NVD's have no order of their own here: the first is named.
        return 0
    return cmp_to_key(compare)(found.fixed_version or "0")
