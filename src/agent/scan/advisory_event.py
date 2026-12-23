from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Self

from agent.advisories import NVD, Advisory, AdvisoryStore, NvdStore, nvd_advisory
from agent.ecosystems import get_ecosystem
from agent.results import Finding, ServerReport
from agent.scan.advisory_event_kind import AdvisoryEventKind
from agent.scan.affected_package import AffectedPackage
from agent.storage import storable_text


@dataclass(frozen=True)
class AdvisoryEvent:
    """The vulnerabilities to classify after something happened, chosen by code (#63, AGT-03).

    `new` and `kev` are asked one by one, the new ones first, then those only in CISA KEV, each
    once however many servers have it (12/16 decision on #49). `malicious` holds MAL- records:
    code answers "matching is enough" for them, so they are never sent to a model.

    `affected` says where each of them was found: for each finding, the server's registered name,
    the package, the installed version, where it was found and when its snapshot was taken
    (#63). `servers` are the names in it. None of these goes to the model that classifies
    (AGT-05). The event record keeps them all. The result message, which may reach the chat
    model, carries names and versions, as SEC-04 allows, but not locations: a path can hold an
    address. No server address is kept (SEC-04).
    """

    kind: AdvisoryEventKind
    new: tuple[Advisory, ...] = ()
    kev: tuple[Advisory, ...] = ()
    malicious: tuple[Advisory, ...] = ()
    servers: tuple[str, ...] = ()
    affected: tuple[AffectedPackage, ...] = ()

    @property
    def advisories(self) -> tuple[Advisory, ...]:
        """The records to ask about, in the order to ask them."""
        return (*self.new, *self.kev)

    def affected_by(self, advisory_id: str) -> tuple[AffectedPackage, ...]:
        """Where a vulnerability of the event was found.

        IDs are compared with NUL and lone surrogates replaced, as the classification history and
        the event record keep them, so an ID read back from either finds its packages too.
        """
        wanted = storable_text(advisory_id)
        return tuple(
            package for package in self.affected if storable_text(package.advisory_id) == wanted
        )

    @classmethod
    def from_reports(
        cls,
        kind: AdvisoryEventKind,
        reports: Iterable[ServerReport],
        store: AdvisoryStore,
        *,
        is_new: Callable[[Advisory], bool],
        in_kev: Callable[[Advisory], bool],
        nvd: NvdStore | None = None,
    ) -> Self:
        """The event for the findings of the latest reports (AGT-05 step 2).

        Only vulnerabilities with a finding are taken: one not installed or out of the affected
        range is not a finding (12/16). Each record is read from `store`, the data the reports
        were matched against, and a finding NVD gave from `nvd` (#108). One the stores no longer
        have, such as a record withdrawn since, is left out, as is an NVD finding without `nvd`.
        Of the rest only new ones and those in KEV are kept, as `is_new` and `in_kev` tell, MAL-
        records too; older ones are covered by check shapes instead (#99). The caller tells how:
        ClassificationJob takes a record published after VULN_AGENT_NEW_SINCE as new, and one
        whose ID or alias is in CISA's KEV list as in KEV (2026-12-20).

        Every finding of a kept record goes into `affected`, under whichever package it was
        found. They are grouped by vulnerability in the order of `new`, `kev` and `malicious`,
        and sorted by server, ecosystem, package, location and version within each. The event is
        the same for the same reports in any order (AGT-03).
        """
        found = sorted(
            ((finding, report) for report in reports for finding in report.findings),
            key=lambda pair: (*_order(pair[0]), pair[1].server),
        )
        where: dict[str, list[AffectedPackage]] = {}
        for finding, report in found:
            where.setdefault(finding.advisory_id, []).append(_affected(finding, report))
        # Each package is read once, however many vulnerabilities it has.
        packages: dict[tuple[str, str], list[Advisory]] = {}
        records: dict[str, Advisory] = {}
        for advisory_id, places in where.items():
            record = pick_record(store, advisory_id, places, packages, nvd)
            if record is not None:
                records[advisory_id] = record

        malicious, new, kev = [], [], []
        for advisory in sorted(records.values(), key=lambda record: record.id):
            fresh = is_new(advisory)
            if not fresh and not in_kev(advisory):
                continue
            advisory = store.described(advisory)
            if advisory.malicious:
                malicious.append(advisory)
            elif fresh:
                new.append(advisory)
            else:
                kev.append(advisory)
        affected = tuple(
            package
            for advisory in (*new, *kev, *malicious)
            for package in sorted(where[advisory.id], key=_package_order)
        )
        names = sorted({package.server for package in affected})
        return cls(kind, tuple(new), tuple(kev), tuple(malicious), tuple(names), affected)


def pick_record(
    store: AdvisoryStore,
    advisory_id: str,
    places: Iterable[AffectedPackage],
    packages: dict[tuple[str, str], list[Advisory]] | None = None,
    nvd: NvdStore | None = None,
) -> Advisory | None:
    """The record an event takes for a vulnerability found at `places`, or None if none is kept.

    The places are looked at by ecosystem, package, location and server, and the record is the
    first one `store` keeps for its package under the package's normalized name, as
    AdvisoryMatcher reads them. So it does not depend on the order of the reports (AGT-03), and
    the event, the administrators' list and their decisions take the same record, which gives
    the same question (classification-admin-api.md, proposal). `packages` keeps what was read,
    by ecosystem and package as the places name them.

    A place NVD found is read from `nvd`, as the NVD record under the place's package (#108).
    Places of OSV's ecosystems are looked at first, whatever their names: so a CVE found both in a
    distribution's package and through NVD takes the OSV record on every distribution, and asks
    the same question whichever release the servers run.
    """
    read = {} if packages is None else packages
    # As the event record keeps IDs, so one read back from it finds its record too.
    wanted = storable_text(advisory_id)
    for place in sorted(places, key=lambda place: (place.ecosystem == NVD, *_place_order(place))):
        if place.ecosystem == NVD:
            found = None if nvd is None else nvd.get(advisory_id)
            if found is not None:
                return nvd_advisory(found, place.package)
            continue
        key = (place.ecosystem, place.package)
        if key not in read:
            read[key] = _advisories(store, place.ecosystem, place.package)
        record = next((a for a in read[key] if storable_text(a.id) == wanted), None)
        if record is not None:
            return record
    return None


def _place_order(place: AffectedPackage) -> tuple[str, str, str, str]:
    return (place.ecosystem, place.package, place.location or "", place.server)


def _order(finding: Finding) -> tuple[str, str, str, str]:
    return (finding.advisory_id, finding.ecosystem, finding.package, finding.location or "")


def _affected(finding: Finding, report: ServerReport) -> AffectedPackage:
    return AffectedPackage(
        finding.advisory_id,
        report.server,
        finding.ecosystem,
        finding.package,
        finding.version,
        finding.location,
        report.collected_at,
    )


def _package_order(package: AffectedPackage) -> tuple[str, ...]:
    # The snapshot's time comes last, only to keep two reports of one server in a fixed order.
    collected = package.collected_at.isoformat() if package.collected_at else ""
    return (
        package.server,
        package.ecosystem,
        package.package,
        package.location or "",
        package.version,
        collected,
    )


def _advisories(store: AdvisoryStore, ecosystem: str, package: str) -> list[Advisory]:
    """The stored records of a package, as AdvisoryMatcher reads them."""
    try:
        known = get_ecosystem(ecosystem)
    except ValueError:
        return []
    return store.find(ecosystem, known.normalize(package))
