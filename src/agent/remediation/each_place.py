"""Where a vulnerability was found, each place once."""

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import replace
from functools import cmp_to_key

from agent.ecosystems import get_ecosystem
from agent.remediation.server_impact import ServerImpact
from agent.results import FixStatus, highest_severity


def each_place(found: Iterable[ServerImpact]) -> list[ServerImpact]:
    """The packages one vulnerability was found in, each once, in the order they came.

    Several records can be of one CVE, such as a GHSA and a PYSEC, and each finds the package. It
    is still one thing to fix. The record with the newest fix is kept, as upgrading to it does
    for the others too, with the highest severity any of them gives. It is suppressed only when
    all of them are (AGT-04).
    """
    places: dict[tuple[str, str, str, str, str | None], list[ServerImpact]] = defaultdict(list)
    for each in found:
        place = (each.server, each.ecosystem, each.package, each.version, each.location)
        places[place].append(each)
    return [
        replace(
            max(records, key=cmp_to_key(compare_fixes)),
            severity=highest_severity(each.severity for each in records),
            suppressed=all(each.suppressed for each in records),
        )
        for records in places.values()
    ]


def compare_fixes(one: ServerImpact, other: ServerImpact) -> int:
    """Which of two findings of a package has the newer fix to install: above 0 for `one`.

    Any fix is newer than none. 0 when they are the same, or have no order that can be told.
    """
    available = (one.fix is FixStatus.AVAILABLE, other.fix is FixStatus.AVAILABLE)
    if available[0] != available[1]:
        return 1 if available[0] else -1
    if not one.fixed_version or not other.fixed_version:
        return 0
    try:
        return get_ecosystem(one.ecosystem).compare(one.fixed_version, other.fixed_version)
    except ValueError:  # NVD's have no order of their own here.
        return 0
