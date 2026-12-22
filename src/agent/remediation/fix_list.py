"""What is left to fix on one server, by package (REM-01)."""

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import replace
from functools import cmp_to_key

from agent.ecosystems import get_ecosystem
from agent.packages import is_kernel
from agent.remediation.impact import Impact
from agent.remediation.package_fix import PackageFix
from agent.remediation.server_impact import ServerImpact
from agent.results import FixStatus, Unknown, severity_rank

# The most packages listed at once. The others are counted, and found with a search.
MOST_LISTED = 30

_Found = tuple[Impact, ServerImpact]


def package_fixes(server: str, impacts: Sequence[Impact]) -> list[PackageFix]:
    """The packages to fix on a server: malicious ones, those with a fix, and the worst first.

    What was suppressed is left out. Made by code (AGT-03).
    """
    groups: dict[tuple[str, str, str, str | None], list[_Found]] = defaultdict(list)
    for impact in impacts:
        for found in impact.servers:
            if found.server == server and not found.suppressed:
                place = (found.ecosystem, found.package, found.version, found.location)
                groups[place].append((impact, found))
    fixes = [
        PackageFix(is_kernel(package), tuple(group), _first(ecosystem, group))
        for (ecosystem, package, _, _), group in groups.items()
    ]
    return sorted(fixes, key=_urgency)


def format_fixes(
    server: str, impacts: Sequence[Impact], unsettled: Unknown | None, search: str = ""
) -> str:
    """The packages to fix as text, each with the vulnerability whose runbook to open.

    `search` keeps the packages and vulnerabilities whose name has it; "kernel" keeps kernels
    whatever their package is called. What was suppressed is counted only.
    """
    wanted = search.strip().lower()
    matching = [
        replace(impact, servers=kept)
        for impact in impacts
        if (kept := tuple(s for s in impact.servers if _matches(impact, s, wanted)))
    ]
    suppressed = sum(
        found.server == server and found.suppressed for i in matching for found in i.servers
    )
    ordered = package_fixes(server, matching)
    lines = [f"To fix on {server}" + (f", matching {search.strip()!r}" if wanted else "") + ":"]
    lines += [f"- {_line(fix)}" for fix in ordered[:MOST_LISTED]]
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


def _urgency(fix: PackageFix) -> tuple[bool, bool, int, int, str]:
    return (
        not fix.malicious,
        not fix.fixable,
        severity_rank(fix.severity),
        fix.in_use,
        fix.first[1].package,
    )


def _first(ecosystem: str, group: list[_Found]) -> _Found:
    if malicious := [each for each in group if each[0].malicious]:
        return malicious[0]
    fixable = [each for each in group if each[1].fix is FixStatus.AVAILABLE]
    if not fixable:
        return group[0]
    return max(fixable, key=lambda each: _version_key(ecosystem, each[1]))


def _line(fix: PackageFix) -> str:
    impact, first = fix.first
    kernel = " (the kernel)" if fix.kernel else ""
    place = f" in {first.location}" if first.location else ""
    count = f"{len(fix.found)} vulnerabilities, worst {fix.severity or 'not rated'}"
    text = f"{first.package}{kernel} {first.version}{place}: {count}"
    if fix.malicious:
        return f"{text}; a malicious package, to remove: {impact.advisory_id}"
    if not fix.fixable:
        return f"{text}; no fix to install yet, such as {impact.advisory_id}"
    return (
        f"{text}; {fix.fixable} fixed by {first.fixed_version}, runbook {impact.advisory_id};"
        f" afterwards: {first.restart}"
    )


def _version_key(ecosystem: str, found: ServerImpact) -> object:
    try:
        compare = get_ecosystem(ecosystem).compare
    except ValueError:  # NVD's have no order of their own here: the first is named.
        return 0
    return cmp_to_key(compare)(found.fixed_version or "0")
