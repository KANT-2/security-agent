from collections import defaultdict
from functools import cmp_to_key

from agent.advisories.advisory import Advisory
from agent.advisories.advisory_store import AdvisoryStore
from agent.advisories.affected_range import AffectedRange
from agent.ecosystems import Ecosystem, get_ecosystem
from agent.packages import Inventory, Package
from agent.results import Finding, FixStatus, ServerReport, Unknown, UnknownReason


class AdvisoryMatcher:
    """Decides which installed packages are affected. Same input, same result (AGT-03)."""

    def __init__(self, store: AdvisoryStore) -> None:
        self.store = store

    def match(self, server: str, inventory: Inventory) -> ServerReport:
        """Match an inventory against the stored advisories.

        Compare versions with the package's own Ecosystem (VUL-02, VUL-04). Keep the inventory's
        unknowns, and add one for each package whose ecosystem has no data or whose version cannot
        be compared (CHK-04). Packages of an ecosystem without data share one unknown. Software
        the inventory marks as not covered is reported apart (CHK-07).
        """
        findings: list[Finding] = []
        uncovered = UnknownReason.NOT_COVERED
        unknowns = [unknown for unknown in inventory.unknowns if unknown.reason is not uncovered]
        not_covered = [unknown for unknown in inventory.unknowns if unknown.reason is uncovered]
        missing: dict[str, str] = {}
        for package in sorted(set(inventory.packages), key=_package_order):
            name = package.ecosystem
            if name not in missing and (absent := self._absent(name)):
                missing[name] = absent
            if name in missing:
                continue
            ecosystem = get_ecosystem(name)
            advisories = self.store.find(name, ecosystem.normalize(package.name))
            try:
                findings += _findings(server, package, ecosystem, advisories)
            except ValueError:
                subject = f"{name} {package.name} {package.version}"
                detail = "the version cannot be compared"
                unknowns.append(Unknown(subject, UnknownReason.INCOMPLETE, detail))
        unknowns += [
            Unknown(f"{name} packages", UnknownReason.NO_ADVISORY_DATA, detail)
            for name, detail in sorted(missing.items())
        ]
        return ServerReport(
            server,
            tuple(findings),
            unknowns=tuple(unknowns),
            not_covered=tuple(sorted(not_covered, key=lambda item: item.subject)),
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


def _findings(
    server: str, package: Package, ecosystem: Ecosystem, advisories: list[Advisory]
) -> list[Finding]:
    """One finding for each record that affects the installed version.

    A record can list a package more than once in one release: once for each Red Hat repository
    or SUSE module, and for Ubuntu once more in Ubuntu Pro. The version is affected only if it is
    affected in all of them: a fix in any one has reached it.
    """
    records: dict[str, list[Advisory]] = defaultdict(list)
    for advisory in advisories:
        records[advisory.id].append(advisory)
    findings = []
    for record, entries in sorted(records.items()):
        ranges = [_affecting(ecosystem, entry, package.version) for entry in entries]
        if not all(found is not None for found in ranges):
            continue
        fix, fixed = _fix(ecosystem, entries, ranges)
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
            )
        )
    return findings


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
    ecosystem: Ecosystem, entries: list[Advisory], ranges: list[list[AffectedRange] | None]
) -> tuple[FixStatus, str | None]:
    """The lowest fixed version, preferring fixes everyone can install to Ubuntu Pro ones."""
    free: list[str] = []
    paid: list[str] = []
    for entry, holding in zip(entries, ranges, strict=True):
        fixes = paid if ecosystem.needs_subscription(entry.ecosystem) else free
        fixes += [r.fixed for r in holding or () if r.fixed is not None]
    by_version = cmp_to_key(ecosystem.compare)
    if free:
        return FixStatus.AVAILABLE, min(free, key=by_version)
    if paid:
        return FixStatus.UBUNTU_PRO_ONLY, min(paid, key=by_version)
    return FixStatus.NONE, None


def _package_order(package: Package) -> tuple[str, str, str, str]:
    return package.ecosystem, package.name, package.version, package.location or ""
