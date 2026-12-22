from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from functools import cmp_to_key

from agent.advisories.cpe import Cpe
from agent.advisories.nvd_configuration import NvdConfiguration
from agent.advisories.nvd_cpe_match import NvdCpeMatch
from agent.advisories.nvd_match import NvdMatch
from agent.advisories.nvd_products import nvd_product
from agent.advisories.nvd_record import NvdRecord
from agent.advisories.nvd_store import NvdStore
from agent.advisories.nvd_version import compare, upstream_version
from agent.packages import PROGRAM, OutsidePackage
from agent.results import Finding, FixStatus, Unknown, UnknownReason

# The ecosystem findings from NVD are named by (#108).
NVD = "NVD"
NOT_DOWNLOADED = "NVD data is not downloaded"
UNCOMPARABLE = "the version cannot be compared"
# The most packages of one server matched against NVD. A server has a few programs of the table;
# past it, someone may be filling the scan with made-up versions, each compared with every record
# of its product (SEC-06). The others are not matched, and the report says so.
MOST_PACKAGES = 50
TOO_MANY = f"the server has more than {MOST_PACKAGES} packages to match against NVD"
# The reasons a record's verdict is left open, in the order they are told (CHK-04).
OTHER_PRODUCT = "applies only with another product, which is not checked"
UNCOMPARABLE_RANGE = "NVD's version range cannot be compared"
UNREADABLE = "NVD's product data cannot be read"

# Operating systems a Linux server is not. Any other OS in a condition is taken to hold.
_OTHER_OS_VENDORS = frozenset({"microsoft", "apple", "freebsd", "netbsd", "openbsd"})
_OTHER_OS = frozenset(
    {
        ("oracle", "solaris"),
        ("sun", "solaris"),
        ("sun", "sunos"),
        ("ibm", "aix"),
        ("ibm", "z\\/os"),
        ("hp", "hp-ux"),
        ("google", "android"),
        ("google", "chrome_os"),
    }
)

# The same as the software a CPE is made for: its Linux builds are not affected.
_OTHER_TARGETS = frozenset({"windows", "macos", "mac_os", "mac_os_x", "iphone_os", "android"})

# Whether something holds: None when it cannot be told.
_State = bool | None


@dataclass(frozen=True)
class _Matched:
    """A CPE of the package's own products that holds the installed version."""

    match: NvdCpeMatch
    all_versions: bool


class NvdMatcher:
    """Matches packages of other repositories against NVD, by the reviewed table (#108).

    Same input, same result (AGT-03): only the table, the stored records and the snapshot's
    packages decide. Nothing is downloaded and no server is read.
    """

    def __init__(self, store: NvdStore) -> None:
        self.store = store

    def match(self, server: str, packages: Iterable[OutsidePackage]) -> NvdMatch:
        """One finding for each record that affects a package the table maps.

        A record affects a package when one of its configurations holds for it:
        - a vulnerable CPE of the package's products covers the upstream version. Without a
          range or version, every version is covered (NO_RANGE).
        - a condition on an operating system holds unless it is one a Linux server is not.
        - a condition on another product cannot be checked, so the record is left open: the
          package is UNKNOWN for it, unless another configuration already affects it (CHK-04).
        A version that cannot be compared leaves the package UNKNOWN too, and so does one before
        the release.
        """
        mapped = [
            (package, product)
            for package in sorted(set(packages), key=_package_order)
            if (product := nvd_product(package)) is not None
        ]
        if not mapped:
            return NvdMatch()
        unknowns: list[Unknown] = []
        if len(mapped) > MOST_PACKAGES:
            mapped = mapped[:MOST_PACKAGES]
            unknowns.append(Unknown(f"{NVD} packages", UnknownReason.INCOMPLETE, TOO_MANY))
        checked = tuple(package for package, _ in mapped)
        if self.store.state() is None:
            unknowns += [
                Unknown(_subject(package), UnknownReason.NO_ADVISORY_DATA, NOT_DOWNLOADED)
                for package in checked
            ]
            return NvdMatch(unknowns=tuple(unknowns), checked=checked)
        findings: list[Finding] = []
        for package, product in mapped:
            try:
                version = upstream_version(package.version)
            except ValueError:
                unknowns.append(Unknown(_subject(package), UnknownReason.INCOMPLETE, UNCOMPARABLE))
                continue
            records = {r.id: r for cpe in product.cpes for r in self.store.find(*cpe)}
            open_records: dict[str, list[str]] = defaultdict(list)
            for record in sorted(records.values(), key=lambda r: r.id):
                matched, reason = _verdict(record, frozenset(product.cpes), version)
                if matched:
                    fix, fixed = _fix(matched)
                    # Only a program installed by hand has a place: its path.
                    place = package.origin if package.manager == PROGRAM else None
                    findings.append(
                        Finding(
                            server,
                            record.id,
                            NVD,
                            package.name,
                            package.version,
                            fix,
                            fixed,
                            place,
                            severity=record.severity,
                        )
                    )
                elif reason:
                    open_records[reason].append(record.id)
            unknowns += [
                Unknown(_subject(package), UnknownReason.INCOMPLETE, f"{reason}: {', '.join(ids)}")
                for reason, ids in sorted(open_records.items(), key=lambda item: _ORDER[item[0]])
            ]
        return NvdMatch(tuple(findings), tuple(unknowns), checked)


_ORDER = {OTHER_PRODUCT: 0, UNCOMPARABLE_RANGE: 1, UNREADABLE: 2}


def _verdict(
    record: NvdRecord, cpes: frozenset[tuple[str, str]], version: str
) -> tuple[list[_Matched], str]:
    """The CPEs that make the record affect the version, or none and why it is left open.

    The reason is empty when the record does not affect the version.
    """
    reasons: set[str] = set()
    for configuration in record.configurations:
        state, matched, why = _configuration(configuration, cpes, version)
        if state is True and matched:
            return matched, ""
        reasons |= why
    return [], min(reasons, key=_ORDER.__getitem__) if reasons else ""


def _configuration(
    configuration: NvdConfiguration, cpes: frozenset[tuple[str, str]], version: str
) -> tuple[_State, list[_Matched], set[str]]:
    """Whether a configuration holds, the package's CPEs that hold in it, and why it is open.

    It is open only if one of the package's vulnerable CPEs holds, or may hold: otherwise the
    configuration is about other software, and what else it needs does not matter.
    """
    node_states: list[_State] = []
    matched: list[_Matched] = []
    ours: list[_State] = []
    reasons: set[str] = set()
    for node in configuration.nodes:
        states = []
        # Why the package's own CPEs are open, and why the others are.
        own_reasons: set[str] = set()
        other_reasons: set[str] = set()
        may_hold = False
        for match in node.matches:
            state, own, reason = _cpe(match, cpes, version)
            states.append(state)
            if reason:
                (own_reasons if own else other_reasons).add(reason)
            if own and match.vulnerable:
                ours.append(state)
                may_hold = may_hold or state is not False
                if state is True:
                    cpe = Cpe.parse(match.criteria)
                    every = cpe is not None and cpe.version == "*" and not _bounded(match)
                    matched.append(_Matched(match, every))
        node_states.append(_negated(_join(node.operator, states), node.negate))
        reasons |= own_reasons
        # Beside a CPE of the package, the others of an OR are alternatives it does not need.
        if node.operator == "AND" or not may_hold:
            reasons |= other_reasons
    state = _negated(_join(configuration.operator or "OR", node_states), configuration.negate)
    if not any(own is not False for own in ours):
        return False, [], set()
    if state is True and matched:
        return True, matched, set()
    if state is False:
        return False, [], set()
    # Open: a condition cannot be checked, or the package's own CPE cannot be compared.
    return None, [], reasons or {UNCOMPARABLE_RANGE}


def _cpe(
    match: NvdCpeMatch, cpes: frozenset[tuple[str, str]], version: str
) -> tuple[_State, bool, str]:
    """Whether one CPE holds for the server, whether it is one of the package's products, and why
    it cannot be told."""
    cpe = Cpe.parse(match.criteria)
    if cpe is None:
        return None, False, UNREADABLE
    if cpe.part == "a" and (cpe.vendor, cpe.product) in cpes:
        try:
            return _covers(match, cpe, version), True, ""
        except ValueError:
            return None, True, UNCOMPARABLE_RANGE
    if cpe.part == "o":
        other = cpe.vendor in _OTHER_OS_VENDORS or (cpe.vendor, cpe.product) in _OTHER_OS
        return not other, False, ""
    # Vulnerable itself or not, another product counts only where the record needs both: a
    # configuration without a CPE of this package that may hold is about other software.
    return None, False, OTHER_PRODUCT


def _covers(match: NvdCpeMatch, cpe: Cpe, version: str) -> bool:
    """Whether the CPE's range, or else its version, covers the version. ValueError if it cannot
    be compared.

    Four kinds of CPE never cover a package's upstream version:
    - `-` for the version: NVD names no version of the product. For the table's products these
      are distribution packaging bugs, such as Debian's postgresql-common scripts (2026-12-21).
    - a version or bound that does not start with a number: another naming scheme of the same
      product, such as NGINX Plus releases r22 to r27 under f5:nginx.
    - a version with an update, such as 7.0:rc1: that is not the release, and an installed version
      before the release is never compared.
    - a build for another operating system, such as docker:docker for windows.
    """
    if cpe.target_sw in _OTHER_TARGETS:
        return False
    bounds = [
        bound
        for bound in (
            match.start_including,
            match.start_excluding,
            match.end_including,
            match.end_excluding,
        )
        if bound
    ]
    if not bounds:
        if cpe.version == "*":
            return True
        listed = cpe.version.replace("\\", "")
        if not listed[:1].isdigit() or cpe.update not in ("*", "-"):
            return False
        return compare(version, listed) == 0
    if not all(bound[:1].isdigit() for bound in bounds):
        return False
    if match.start_including and compare(version, match.start_including) < 0:
        return False
    if match.start_excluding and compare(version, match.start_excluding) <= 0:
        return False
    if match.end_including and compare(version, match.end_including) > 0:
        return False
    return not (match.end_excluding and compare(version, match.end_excluding) >= 0)


def _bounded(match: NvdCpeMatch) -> bool:
    return bool(
        match.start_including or match.start_excluding or match.end_including or match.end_excluding
    )


def _join(operator: str, states: list[_State]) -> _State:
    """AND or OR of values that may be unknown (None)."""
    if operator == "AND":
        if False in states:
            return False
        return None if None in states else True
    if True in states:
        return True
    return None if None in states else False


def _negated(state: _State, negate: bool) -> _State:
    return state if not negate or state is None else not state


def _fix(matched: list[_Matched]) -> tuple[FixStatus, str | None]:
    """The lowest version NVD gives as fixed upstream, else whether NVD gives no range at all."""
    fixes = [m.match.end_excluding for m in matched if m.match.end_excluding]
    if fixes:
        try:
            return FixStatus.UPSTREAM, min(fixes, key=cmp_to_key(compare))
        except ValueError:
            return FixStatus.UPSTREAM, min(fixes)
    if any(m.all_versions for m in matched):
        return FixStatus.NO_RANGE, None
    return FixStatus.NONE, None


def _subject(package: OutsidePackage) -> str:
    return f"{NVD} {package.name} {package.version}"


def _package_order(package: OutsidePackage) -> tuple[str, str, str, str]:
    return package.manager, package.name, package.version, package.origin
