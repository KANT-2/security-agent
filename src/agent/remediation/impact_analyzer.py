from collections import defaultdict
from collections.abc import Mapping
from dataclasses import replace

from agent.probes import FactCatalog
from agent.remediation.impact import Impact
from agent.remediation.kernel_release import newer_kernels
from agent.remediation.package_services import is_kernel, is_library, services_of
from agent.remediation.restart import Restart
from agent.remediation.server_impact import ServerImpact
from agent.remediation.service_state import ServiceState
from agent.results import Finding, Unknown, UnknownReason
from agent.scan import ReportStore, SuppressionStore, SuppressionTarget
from agent.snapshots import Snapshot, SnapshotStore


class ImpactAnalyzer:
    """Groups unresolved findings by vulnerability, with what each server needs (#59).

    Made by code from stored findings and snapshots alone: it never connects to a server and no
    model takes part (AGT-03, CHK-06). What could not be told is an unknown with its reason
    (CHK-04).
    """

    def __init__(
        self,
        reports: ReportStore,
        snapshots: SnapshotStore,
        catalog: FactCatalog,
        suppressions: SuppressionStore | None = None,
    ) -> None:
        self.reports = reports
        self.snapshots = snapshots
        self.catalog = catalog
        self.suppressions = suppressions

    def analyze(self, server: str | None = None) -> list[Impact]:
        """The impact of every unresolved finding, of one server or all of them.

        Fixable vulnerabilities come first, then those on more servers.
        """
        findings = self.reports.open_findings(server)
        servers = sorted({f.server for f in findings})
        snapshots = {name: self.snapshots.latest(name) for name in servers}
        suppressed = {name: self._suppressed(name) for name in servers}
        # The service facts: which fact of the catalog says whether a service runs.
        running = {
            spec.subject: spec.name
            for spec in self.catalog.all()
            if spec.probe == "service" and spec.key == "running"
        }
        grouped: dict[str, list[ServerImpact]] = defaultdict(list)
        malicious: dict[str, bool] = defaultdict(bool)
        for finding in findings:
            grouped[finding.advisory_id].append(
                _server_impact(
                    finding,
                    snapshots[finding.server],
                    running,
                    finding.advisory_id in suppressed[finding.server],
                )
            )
            malicious[finding.advisory_id] |= finding.malicious
        impacts = [
            Impact(advisory, tuple(affected), malicious[advisory])
            for advisory, affected in grouped.items()
        ]
        return sorted(impacts, key=lambda i: (not i.fixable, -len(i.servers), i.advisory_id))

    def _suppressed(self, server: str) -> set[str]:
        if self.suppressions is None:
            return set()
        return {
            s.target
            for s in self.suppressions.active_for(server)
            if s.target_kind is SuppressionTarget.ADVISORY
        }


def _restart(finding: Finding) -> Restart:
    if finding.location is not None:
        return Restart.APPLICATION
    if is_kernel(finding.package):
        return Restart.REBOOT
    if services_of(finding.package):
        return Restart.SERVICES
    if is_library(finding.package):
        return Restart.LIBRARY_USERS
    return Restart.UNKNOWN


def _server_impact(
    finding: Finding, snapshot: Snapshot | None, running: Mapping[str, str], suppressed: bool
) -> ServerImpact:
    restart = _restart(finding)
    impact = ServerImpact(
        finding.server,
        finding.ecosystem,
        finding.package,
        finding.version,
        finding.fix,
        finding.fixed_version,
        finding.location,
        restart,
        suppressed=suppressed,
    )
    if snapshot is None:
        unknown = Unknown("snapshot", UnknownReason.NOT_COLLECTED, "no snapshot since registered")
        return replace(impact, unknowns=(unknown,))
    services: list[ServiceState] = []
    unknowns: list[Unknown] = []
    if restart is Restart.SERVICES:
        _read_services(services_of(finding.package), snapshot, running, services, unknowns)
    reboot_pending = None
    if restart is Restart.REBOOT:
        if snapshot.system is None:
            unknowns.append(Unknown("running kernel", UnknownReason.NOT_COLLECTED))
        elif snapshot.inventory.kernels is None:
            unknowns.append(Unknown("installed kernels", UnknownReason.NOT_COLLECTED))
        else:
            kernels = snapshot.inventory.kernels
            reboot_pending = bool(newer_kernels(snapshot.system.running_kernel, kernels))
    return replace(
        impact,
        collected_at=snapshot.collected_at,
        services=tuple(services),
        unknowns=tuple(unknowns),
        reboot_pending=reboot_pending,
    )


def _read_services(
    names: tuple[str, ...],
    snapshot: Snapshot,
    running: Mapping[str, str],
    services: list[ServiceState],
    unknowns: list[Unknown],
) -> None:
    """Read the state of each service the catalog has a fact for, from the snapshot."""
    known = [name for name in names if name in running]
    if not known:
        unknowns.append(
            Unknown("/".join(names), UnknownReason.NOT_COLLECTED, "no service fact in the catalog")
        )
    for name in known:
        fact = running[name]
        if fact in snapshot.facts:
            services.append(ServiceState(name, bool(snapshot.facts[fact])))
        elif fact in snapshot.missing:
            missing = snapshot.missing[fact]
            unknowns.append(Unknown(name, missing.reason, missing.detail))
        else:
            unknowns.append(
                Unknown(name, UnknownReason.NOT_COLLECTED, "not read in the latest snapshot")
            )
