from collections.abc import Iterable
from dataclasses import dataclass
from typing import Self

from agent.advisories import Advisory, AdvisoryStore
from agent.results import ServerReport
from agent.scan.event_kind import EventKind


@dataclass(frozen=True)
class Event:
    """Something that happened, and the vulnerabilities it is about.

    Code decides which vulnerabilities affect a server before the event is made, never a model
    (AGT-03). `servers` holds registered names, never addresses (SEC-04).
    """

    kind: EventKind
    advisories: tuple[Advisory, ...] = ()
    servers: tuple[str, ...] = ()

    @classmethod
    def from_reports(
        cls, kind: EventKind, new_reports: Iterable[ServerReport], store: AdvisoryStore
    ) -> Self:
        """Make the event for reports that hold only what is new (VUL-06).

        Each vulnerability with a finding is listed once, and no other. A finding whose advisory
        is no longer stored is left out here and stays in its report.
        """
        advisories: dict[str, Advisory] = {}
        servers: list[str] = []
        for report in new_reports:
            if report.findings:
                servers.append(report.server)
            for finding in report.findings:
                if finding.advisory_id in advisories:
                    continue
                for advisory in store.find(finding.ecosystem, finding.package):
                    if advisory.id == finding.advisory_id:
                        advisories[advisory.id] = advisory
                        break
        return cls(kind, tuple(advisories.values()), tuple(servers))
