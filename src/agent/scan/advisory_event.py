from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Self

from agent.advisories import Advisory, AdvisoryStore
from agent.ecosystems import get_ecosystem
from agent.results import Finding, ServerReport
from agent.scan.advisory_event_kind import AdvisoryEventKind


@dataclass(frozen=True)
class AdvisoryEvent:
    """The vulnerabilities to classify after something happened, chosen by code (#63, AGT-03).

    `new` and `kev` are asked one by one, the new ones first, then those only in CISA KEV, each
    once however many servers have it (12/16 decision on #49). `malicious` holds MAL- records:
    code answers "matching is enough" for them, so they are never sent to a model. `servers`
    are the registered names of the servers with a finding of any of them. They go only to the
    result for the administrator, never to a model; addresses are not kept at all (SEC-04).
    """

    kind: AdvisoryEventKind
    new: tuple[Advisory, ...] = ()
    kev: tuple[Advisory, ...] = ()
    malicious: tuple[Advisory, ...] = ()
    servers: tuple[str, ...] = ()

    @property
    def advisories(self) -> tuple[Advisory, ...]:
        """The records to ask about, in the order to ask them."""
        return (*self.new, *self.kev)

    @classmethod
    def from_reports(
        cls,
        kind: AdvisoryEventKind,
        reports: Iterable[ServerReport],
        store: AdvisoryStore,
        *,
        is_new: Callable[[Advisory], bool],
        in_kev: Callable[[Advisory], bool],
    ) -> Self:
        """The event for the findings of the latest reports (AGT-05 step 2).

        Only vulnerabilities with a finding are taken: one not installed or out of the affected
        range is not a finding (12/16). Each record is read from `store`, the data the reports
        were matched against. One the store no longer has, such as a record withdrawn since, is
        left out. Of the rest only new ones and those in KEV are kept, as `is_new` and `in_kev`
        tell, MAL- records too; older ones are covered by check shapes instead (#99). How a
        record is new and where KEV comes from are not decided yet (#49), so the caller tells.
        The event is the same for the same reports in any order (AGT-03).
        """
        found = sorted(
            ((finding, report.server) for report in reports for finding in report.findings),
            key=lambda pair: (*_order(pair[0]), pair[1]),
        )
        packages: dict[tuple[str, str], list[Advisory]] = {}
        records: dict[str, Advisory] = {}
        servers: dict[str, set[str]] = {}
        for finding, server in found:
            servers.setdefault(finding.advisory_id, set()).add(server)
            if finding.advisory_id in records:
                continue
            # Each package is read once. The record of an ID is the one of its first finding
            # that the store still has, so it does not depend on the order of the reports.
            key = (finding.ecosystem, finding.package)
            if key not in packages:
                packages[key] = _advisories(store, finding)
            record = next((a for a in packages[key] if a.id == finding.advisory_id), None)
            if record is not None:
                records[finding.advisory_id] = record

        malicious, new, kev = [], [], []
        for advisory in sorted(records.values(), key=lambda record: record.id):
            fresh = is_new(advisory)
            if not fresh and not in_kev(advisory):
                continue
            if advisory.malicious:
                malicious.append(advisory)
            elif fresh:
                new.append(advisory)
            else:
                kev.append(advisory)
        kept = [*malicious, *new, *kev]
        names = sorted({name for advisory in kept for name in servers[advisory.id]})
        return cls(kind, tuple(new), tuple(kev), tuple(malicious), tuple(names))


def _order(finding: Finding) -> tuple[str, str, str, str]:
    return (finding.advisory_id, finding.ecosystem, finding.package, finding.location or "")


def _advisories(store: AdvisoryStore, finding: Finding) -> list[Advisory]:
    """The stored records of a finding's package, as AdvisoryMatcher reads them."""
    try:
        ecosystem = get_ecosystem(finding.ecosystem)
    except ValueError:
        return []
    return store.find(finding.ecosystem, ecosystem.normalize(finding.package))
