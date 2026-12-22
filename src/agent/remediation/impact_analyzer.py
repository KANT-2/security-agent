from collections import defaultdict
from collections.abc import Mapping
from dataclasses import replace

from agent.advisories import AdvisoryStore
from agent.ecosystems import get_ecosystem
from agent.packages import is_kernel, is_library, services_of
from agent.probes import FactCatalog
from agent.remediation.impact import Impact
from agent.remediation.kernel_release import newer_kernels
from agent.remediation.restart import Restart
from agent.remediation.server_impact import ServerImpact
from agent.remediation.service_state import ServiceState
from agent.results import Finding, ServerReport, Unknown, UnknownReason, severity_rank
from agent.scan import (
    RUNNING_SERVICES,
    OpenFinding,
    ReportStore,
    SuppressionStore,
    SuppressionTarget,
)
from agent.snapshots import Snapshot, SnapshotStore

# What each kind of restart leaves unknown, as nothing here reads which processes run what.
_NOT_READ = {
    Restart.LIBRARY_USERS: Unknown(
        "library users", UnknownReason.NOT_COLLECTED, "processes that loaded it are not read"
    ),
    Restart.APPLICATION: Unknown(
        "application", UnknownReason.NOT_COLLECTED, "processes that run it are not read"
    ),
    Restart.UNKNOWN: Unknown(
        "restart", UnknownReason.NOT_COLLECTED, "the package is not in the table of services"
    ),
}


class ImpactAnalyzer:
    """Groups unresolved findings by vulnerability, with what each server needs (#59).

    Made by code from stored findings, snapshots and advisories alone: it never connects to a
    server and no model takes part (AGT-03, CHK-06). What could not be told is an unknown with its
    reason (CHK-04). Without `advisories`, findings are grouped by their OSV record.
    """

    def __init__(
        self,
        reports: ReportStore,
        snapshots: SnapshotStore,
        catalog: FactCatalog,
        suppressions: SuppressionStore | None = None,
        advisories: AdvisoryStore | None = None,
    ) -> None:
        self.reports = reports
        self.snapshots = snapshots
        self.catalog = catalog
        self.suppressions = suppressions
        self.advisories = advisories

    def not_settled(self) -> list[Unknown]:
        """The registered servers whose lack of a finding does not mean they are clean, with the
        reason. See ReportStore.not_settled (CHK-04)."""
        return self.reports.not_settled()

    def analyze(self, server: str | None = None) -> list[Impact]:
        """The impact of every unresolved finding, of one server or all of them.

        Malicious packages come first (VUL-05), then fixable vulnerabilities, then the most
        severe, then those on more servers.
        """
        found = self._lowered(self.reports.open_findings(server))
        servers = sorted({f.finding.server for f in found})
        snapshots = {name: self.snapshots.latest(name) for name in servers}
        suppressed = {name: self._suppressed(name) for name in servers}
        # The service facts: which fact of the catalog says whether a service runs.
        running = {
            spec.subject: spec.name
            for spec in self.catalog.all()
            if spec.probe == "service" and spec.key == "running"
        }
        named: dict[tuple[str, str], dict[str, str]] = {}
        grouped: dict[str, list[ServerImpact]] = defaultdict(list)
        malicious: dict[str, bool] = defaultdict(bool)
        for item in found:
            finding = item.finding
            group = self._vulnerability(finding, named)
            grouped[group].append(
                _server_impact(
                    item,
                    snapshots[finding.server],
                    running,
                    finding.advisory_id in suppressed[finding.server],
                )
            )
            malicious[group] |= finding.malicious
        impacts = [
            Impact(
                group,
                tuple(affected),
                malicious[group],
                tuple(sorted({s.advisory_id for s in affected})),
            )
            for group, affected in grouped.items()
        ]
        return sorted(
            impacts,
            key=lambda i: (
                not i.malicious,
                not i.fixable,
                severity_rank(i.severity),
                -i.server_count,
                i.advisory_id,
            ),
        )

    def _vulnerability(self, finding: Finding, named: dict[tuple[str, str], dict[str, str]]) -> str:
        """The CVE a finding's record names alone, or the record's own id.

        `named` keeps what the records of each package name, so they are read once and not for
        each finding: a kernel has thousands of records, and hundreds of findings.
        """
        if finding.advisory_id.startswith("CVE-") or self.advisories is None:
            return finding.advisory_id
        try:
            ecosystem = get_ecosystem(finding.ecosystem)
        except ValueError:
            return finding.advisory_id
        package = ecosystem.normalize(finding.package)
        place = (finding.ecosystem, package)
        if place not in named:
            named[place] = {}
            for advisory in self.advisories.find(*place):
                cves = {a for a in advisory.aliases if a.startswith("CVE-")}
                if len(cves) == 1:
                    named[place].setdefault(advisory.id, cves.pop())
        return named[place].get(finding.advisory_id, finding.advisory_id)

    def _lowered(self, found: list[OpenFinding]) -> list[OpenFinding]:
        """The findings with the severities administrators lowered on their servers (AGT-04)."""
        if self.suppressions is None:
            return found
        by_server: dict[str, list[Finding]] = defaultdict(list)
        for item in found:
            by_server[item.finding.server].append(item.finding)
        lowered = {
            name: iter(self.suppressions.with_lowered(ServerReport(name, tuple(findings))).findings)
            for name, findings in by_server.items()
        }
        return [replace(item, finding=next(lowered[item.finding.server])) for item in found]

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
    item: OpenFinding, snapshot: Snapshot | None, running: Mapping[str, str], suppressed: bool
) -> ServerImpact:
    finding = item.finding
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
        advisory_id=finding.advisory_id,
        found_at=item.collected_at,
        suppressed=suppressed,
        severity=finding.severity,
        exposure=finding.exposure,
    )
    if snapshot is None:
        unknown = Unknown("snapshot", UnknownReason.NOT_COLLECTED, "no snapshot since registered")
        return replace(impact, unknowns=(unknown,))
    if finding.location is None:
        impact = replace(impact, binaries=snapshot.inventory.binaries)
    services: list[ServiceState] = []
    unknowns: list[Unknown] = []
    if item.collected_at != snapshot.collected_at:
        # The latest snapshot did not read the package, so its version may have changed since.
        when = item.collected_at.isoformat() if item.collected_at else "an earlier scan"
        detail = f"the latest snapshot did not read it; the version is from {when}"
        unknowns.append(Unknown(finding.package, UnknownReason.INCOMPLETE, detail))
    if restart is Restart.SERVICES:
        _read_services(services_of(finding.package), snapshot, running, services, unknowns)
    if restart in _NOT_READ:
        unknowns.append(_NOT_READ[restart])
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
    """Read the state of each service from the snapshot. A service the catalog has no fact for is
    unknown, even when another name of it was read: on Red Hat sshd runs and ssh does not exist.
    The list of what runs tells of such a service: those of its names that run, or that none does.
    """
    listed = snapshot.facts.get(RUNNING_SERVICES)
    if isinstance(listed, tuple) and not any(name in running for name in names):
        active = [name for name in names if name in listed]
        services += [ServiceState(name, name in active) for name in active or names]
        return
    for name in names:
        fact = running.get(name)
        if fact is None:
            detail = "no service fact in the catalog"
            unknowns.append(Unknown(name, UnknownReason.NOT_COLLECTED, detail))
        elif fact in snapshot.facts:
            services.append(ServiceState(name, bool(snapshot.facts[fact])))
        elif fact in snapshot.missing:
            missing = snapshot.missing[fact]
            unknowns.append(Unknown(name, missing.reason, missing.detail))
        else:
            unknowns.append(
                Unknown(name, UnknownReason.NOT_COLLECTED, "not read in the latest snapshot")
            )
