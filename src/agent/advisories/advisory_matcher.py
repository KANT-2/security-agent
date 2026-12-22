from collections import defaultdict
from collections.abc import Iterable
from dataclasses import replace
from functools import cmp_to_key

from agent.advisories.advisory import Advisory
from agent.advisories.advisory_store import AdvisoryStore
from agent.advisories.affected_range import AffectedRange
from agent.advisories.nvd_matcher import NVD, NvdMatcher
from agent.ecosystems import Ecosystem, get_ecosystem
from agent.packages import CONTAINER, PROGRAM, UNMANAGED, Inventory, OutsidePackage, Package
from agent.results import (
    Finding,
    FixStatus,
    ServerReport,
    Unknown,
    UnknownReason,
    highest_severity,
)

# Maven names are groupId:artifactId. A jar known only by its file name is named by its artifactId
# alone, and its groupId is looked up in the data (JavaCollector, decided 2026-12-22).
_MAVEN = "Maven"
# How many names an unknown lists when several packages have the artifactId, and how many places
# of the jar (proposals).
_CANDIDATES = 5
_PLACES = 3


class AdvisoryMatcher:
    """Decides which installed packages are affected. Same input, same result (AGT-03)."""

    def __init__(self, store: AdvisoryStore, nvd: NvdMatcher | None = None) -> None:
        """`nvd` matches the packages of other repositories that OSV does not cover (#108).
        Without it they all stay not covered."""
        self.store = store
        self.nvd = nvd

    def match(self, server: str, inventory: Inventory) -> ServerReport:
        """Match an inventory against the stored advisories.

        Compare versions with the package's own Ecosystem (VUL-02, VUL-04). Keep the inventory's
        unknowns, and add one for each package whose ecosystem has no data or whose version cannot
        be compared (CHK-04). Packages of an ecosystem without data share one unknown. Software
        the inventory marks as not covered is reported apart (CHK-07), except the packages of
        other repositories that are matched against NVD (#108).

        A Maven package named by its artifactId alone is matched as the one package of the data
        with that artifactId. If several have it, it is unknown, and the unknown names them and
        where the jar is; if none has, nothing is known against it (decided 2026-12-22). A company's
        own common-1.0-SNAPSHOT.jar must not be reported as someone else's vulnerable library, so
        such a jar is a finding only if the data lists its version as a release of that package.
        If it does not and the version would be affected, it is unknown (2026-12-22). This is the
        one place the matcher knows an ecosystem by name: only Maven's collector finds
        packages whose full name the server does not tell, and the lookup needs the store.
        """
        findings: list[Finding] = []
        uncovered = UnknownReason.NOT_COVERED
        unknowns = [unknown for unknown in inventory.unknowns if unknown.reason is not uncovered]
        not_covered = [unknown for unknown in inventory.unknowns if unknown.reason is uncovered]
        missing: dict[str, str] = {}
        # Maven packages by artifactId, read once and only if a package needs them.
        artifacts: dict[str, list[str]] | None = None
        # Jars whose artifactId several packages have: their candidates and places.
        ambiguous: dict[tuple[str, str], tuple[list[str], list[str]]] = {}
        # Jars that may be a vulnerable package, or only share its artifactId, and their places.
        doubtful: dict[tuple[str, str], list[str]] = defaultdict(list)
        for package in sorted(set(inventory.packages), key=_package_order):
            name = package.ecosystem
            if name not in missing and (absent := self._absent(name)):
                missing[name] = absent
            if name in missing:
                continue
            if not package.plain:
                # Only in snapshots from before collecting left such packages out (SEC-06).
                detail = "its name, version or place cannot be used"
                subject = f"{name} {package.name}"
                unknowns.append(Unknown(subject, UnknownReason.INCOMPLETE, detail))
                continue
            ecosystem = get_ecosystem(name)
            by_file_name = name == _MAVEN and ":" not in package.name
            if by_file_name:
                if artifacts is None:
                    artifacts = _by_artifact(self.store.package_names(_MAVEN))
                candidates = artifacts.get(package.name, [])
                if len(candidates) > 1:
                    _, places = ambiguous.setdefault(
                        (package.name, package.version), (candidates, [])
                    )
                    if package.location:
                        places.append(package.location)
                if len(candidates) != 1:
                    continue
                package = replace(package, name=candidates[0])
            advisories = self.store.find(name, ecosystem.normalize(package.name))
            try:
                found = _findings(server, package, ecosystem, advisories)
            except ValueError:
                subject = f"{name} {package.name} {package.version}"
                detail = "the version cannot be compared"
                unknowns.append(Unknown(subject, UnknownReason.INCOMPLETE, detail))
                continue
            if found and by_file_name and not _released(package.version, advisories):
                places = doubtful[package.name, package.version]
                if package.location:
                    places.append(package.location)
                continue
            findings += found
        unknowns += [
            _ambiguous(artifact, version, candidates, places)
            for (artifact, version), (candidates, places) in ambiguous.items()
        ]
        unknowns += [
            _doubtful(package, version, places) for (package, version), places in doubtful.items()
        ]
        unknowns += [
            Unknown(f"{name} packages", UnknownReason.NO_ADVISORY_DATA, detail)
            for name, detail in sorted(missing.items())
        ]
        checked: tuple[OutsidePackage, ...] = ()
        if self.nvd is not None and inventory.outside:
            nvd = self.nvd.match(server, inventory.outside)
            findings += nvd.findings
            unknowns += nvd.unknowns
            checked = nvd.checked
            not_covered = _without(not_covered, checked)
        return ServerReport(
            server,
            tuple(findings),
            unknowns=tuple(unknowns),
            not_covered=tuple(sorted(not_covered, key=lambda item: item.subject)),
            nvd_checked=tuple(f"{package.name} {package.version}" for package in checked),
        )

    def names(self, findings: Iterable[Finding]) -> frozenset[str]:
        """Every id the vulnerabilities found go by: those of the records that found them, and the
        aliases of these, such as the CVE ids an Ubuntu or Red Hat record covers (CHK-03).

        Those of packages in containers are left out: checks weigh them against the settings of the
        server, which say nothing about a container (#200)."""
        by_package: dict[tuple[str, str], set[str]] = defaultdict(set)
        for finding in findings:
            if (finding.location or "").startswith(CONTAINER):
                continue
            by_package[finding.ecosystem, finding.package].add(finding.advisory_id)
        names: set[str] = set()
        for (ecosystem, package), records in by_package.items():
            names |= records
            # NVD's records are the CVEs themselves.
            if ecosystem == NVD:
                continue
            for advisory in self.store.find(ecosystem, get_ecosystem(ecosystem).normalize(package)):
                if advisory.id in records:
                    names.update(advisory.aliases)
        return frozenset(names)

    def cves(self, findings: Iterable[Finding]) -> dict[Finding, tuple[str, ...]]:
        """The CVE ids the record of each finding is about, as `names` tells them together (#99)."""
        by_package: dict[tuple[str, str], list[Finding]] = defaultdict(list)
        for finding in findings:
            by_package[finding.ecosystem, finding.package].append(finding)
        found: dict[Finding, tuple[str, ...]] = {}
        for (ecosystem, package), group in by_package.items():
            ids = {finding.advisory_id: {finding.advisory_id} for finding in group}
            if ecosystem != NVD:
                name = get_ecosystem(ecosystem).normalize(package)
                for advisory in self.store.find(ecosystem, name):
                    if advisory.id in ids:
                        ids[advisory.id].update(advisory.aliases)
            for finding in group:
                cves = (each for each in ids[finding.advisory_id] if each.startswith("CVE-"))
                found[finding] = tuple(sorted(cves))
        return found

    def not_named(self, ids: Iterable[str]) -> tuple[str, ...]:
        """Those of the ids that no vulnerability data on disk names, so nothing could ever be
        found by them (CHK-03). It reads all of the data, so not for every scan."""
        return tuple(
            each
            for each in ids
            if not self.store.names(each) and (self.nvd is None or not self.nvd.store.names(each))
        )

    def _absent(self, name: str) -> str:
        """Why there is no data to match packages of an ecosystem against, or "" if there is."""
        try:
            get_ecosystem(name)
        except ValueError:
            return "not a supported ecosystem"
        if self.store.updated_at(name) is None:
            return "not downloaded"
        if self.store.count(name) == 0:
            return "OSV has no data for it"
        return ""


def _by_artifact(names: list[str]) -> dict[str, list[str]]:
    """Maven's groupId:artifactId names by their artifactId, each list in order."""
    found: dict[str, list[str]] = defaultdict(list)
    for name in names:
        _, colon, artifact = name.partition(":")
        if colon:
            found[artifact].append(name)
    return found


def _ambiguous(artifact: str, version: str, candidates: list[str], places: list[str]) -> Unknown:
    """A jar whose artifactId several Maven packages of the data have: which one it is cannot be
    told, so neither can whether it is affected. One unknown for each artifactId and version, which
    names where the jar was found."""
    detail = (
        f"its groupId is not known, and {len(candidates)} packages in the data have the"
        f" artifactId {artifact}: {_shortened(candidates, _CANDIDATES)}"
    )
    if places:
        detail += f"; found in {_shortened(places, _PLACES)}"
    return Unknown(f"{_MAVEN} {artifact} {version}", UnknownReason.INCOMPLETE, detail)


def _released(version: str, advisories: list[Advisory]) -> bool:
    """Whether a record lists the version, letter for letter, as a release of its package."""
    return any(
        version in advisory.releases or version in advisory.versions for advisory in advisories
    )


def _doubtful(package: str, version: str, places: list[str]) -> Unknown:
    """A jar with the artifactId of a vulnerable package, in a version the data does not list as a
    release of it. One unknown for each version, which names where the jar was found."""
    detail = (
        f"its groupId is not known: it may be {package}, which is vulnerable in this version, or"
        " another library of the same name, as the data does not list this version as a release"
    )
    if places:
        detail += f"; found in {_shortened(places, _PLACES)}"
    artifact = package.partition(":")[2]
    return Unknown(f"{_MAVEN} {artifact} {version}", UnknownReason.INCOMPLETE, detail)


def _shortened(names: list[str], most: int) -> str:
    shown = ", ".join(names[:most])
    if len(names) > most:
        shown += f" and {len(names) - most} more"
    return shown


def _without(not_covered: list[Unknown], checked: tuple[OutsidePackage, ...]) -> list[Unknown]:
    """The not covered entries without the packages matched against NVD.

    The collectors list such packages by name, one entry for each origin. An entry whose names
    were all matched goes. So does a program installed by hand from the entries of /opt and
    /usr/local: its own file, or the folder that has its name, such as /opt/nginx-1.24.0 (#199).
    Another folder stays, as what else is in it is not checked.
    """
    matched: dict[str, set[str]] = defaultdict(set)
    programs = [package for package in checked if package.manager == PROGRAM]
    for package in checked:
        matched[f"packages from {package.origin}"].add(package.name)
    kept = []
    for item in not_covered:
        if item.subject == UNMANAGED:
            matched[UNMANAGED] = {
                entry for entry in item.detail.split(", ") if any(_is(p, entry) for p in programs)
            }
        if item.subject not in matched:
            kept.append(item)
            continue
        names = [name for name in item.detail.split(", ") if name not in matched[item.subject]]
        if names:
            kept.append(replace(item, detail=", ".join(names)))
    return kept


def _is(program: OutsidePackage, entry: str) -> bool:
    """Whether an entry of /opt or /usr/local is the program: its file or the folder of its name."""
    folder = entry.rpartition("/")[2].lower()
    return program.origin == entry or (
        program.origin.startswith(f"{entry}/") and program.name in folder
    )


def _findings(
    server: str, package: Package, ecosystem: Ecosystem, advisories: list[Advisory]
) -> list[Finding]:
    """One finding for each record that affects the installed version.

    A record can list a package more than once in one release: once for each Red Hat repository
    or SUSE module, and for Ubuntu once more in Ubuntu Pro. The version is affected only if it is
    affected in all of them: a fix in any one has reached it.

    A record can also list a package more than once in one OSV ecosystem, as GitHub's records do
    with one entry for each affected range. Those entries are one list of ranges: the version is
    affected in that ecosystem if any of them holds it (VUL-04).
    """
    records: dict[str, list[Advisory]] = defaultdict(list)
    for advisory in advisories:
        records[advisory.id].append(advisory)
    findings = []
    for record, entries in sorted(records.items()):
        holding = _holding(ecosystem, entries, package.version)
        if holding is None:
            continue
        fix, fixed = _fix(ecosystem, holding)
        findings.append(
            Finding(
                server,
                record,
                package.ecosystem,
                package.name,
                package.version,
                fix,
                fixed,
                package.location,
                any(entry.malicious for entry in entries),
                highest_severity(entry.severity for entry in entries),
            )
        )
    return findings


def _holding(
    ecosystem: Ecosystem, entries: list[Advisory], version: str
) -> dict[str, list[AffectedRange]] | None:
    """The ranges that hold the version in each OSV ecosystem a record names, or None if the
    version is not affected in one of them."""
    by_ecosystem: dict[str, list[Advisory]] = defaultdict(list)
    for entry in entries:
        by_ecosystem[entry.ecosystem].append(entry)
    holding: dict[str, list[AffectedRange]] = {}
    for osv_name, group in sorted(by_ecosystem.items()):
        affecting = [
            ranges
            for entry in group
            if (ranges := _affecting(ecosystem, entry, version)) is not None
        ]
        if not affecting:
            return None
        holding[osv_name] = [held for ranges in affecting for held in ranges]
    return holding


def _affecting(
    ecosystem: Ecosystem, advisory: Advisory, version: str
) -> list[AffectedRange] | None:
    """The ranges of an advisory that hold the version, or None if it is not affected.

    A version listed by itself is affected with no range, so it has no known fix.
    """
    holding = [r for r in advisory.ranges if _holds(ecosystem, r, version)]
    if holding:
        return holding
    if any(ecosystem.compare(version, listed) == 0 for listed in advisory.versions):
        return []
    return None


def _holds(ecosystem: Ecosystem, affected: AffectedRange, version: str) -> bool:
    if affected.introduced not in ("", "0") and ecosystem.compare(version, affected.introduced) < 0:
        return False
    if affected.fixed is not None:
        return ecosystem.compare(version, affected.fixed) < 0
    if affected.last_affected is not None:
        return ecosystem.compare(version, affected.last_affected) <= 0
    return True


def _fix(
    ecosystem: Ecosystem, holding: dict[str, list[AffectedRange]]
) -> tuple[FixStatus, str | None]:
    """The lowest fixed version, preferring fixes everyone can install to Ubuntu Pro ones."""
    free: list[str] = []
    paid: list[str] = []
    for osv_name, ranges in holding.items():
        fixes = paid if ecosystem.needs_subscription(osv_name) else free
        fixes += [r.fixed for r in ranges if r.fixed is not None]
    by_version = cmp_to_key(ecosystem.compare)
    if free:
        return FixStatus.AVAILABLE, min(free, key=by_version)
    if paid:
        return FixStatus.UBUNTU_PRO_ONLY, min(paid, key=by_version)
    return FixStatus.NONE, None


def _package_order(package: Package) -> tuple[str, str, str, str]:
    return package.ecosystem, package.name, package.version, package.location or ""
