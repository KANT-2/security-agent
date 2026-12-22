from collections.abc import Sequence
from dataclasses import replace

from agent.advisories import AdvisoryMatcher, KernelCveStore, modules_of
from agent.packages import CONTAINER, is_kernel, services_of
from agent.probes import Value
from agent.results import Exposure, ExposureKind, Finding, ServerReport
from agent.snapshots import Snapshot

# The facts it reads, as the first catalog names them (CHK-06).
LOADED = "kernel.modules"
BLOCKED = "kernel.modules_blocked"
RUNNING_SERVICES = "services.running"


class ExposureReader:
    """Tells for each vulnerability whether what it is in runs on the server (#99).

    Two shapes cover most past vulnerabilities without a model and without a check for each: the
    kernel module a kernel CVE is in, and the services of a server program. It uses the snapshot
    and the data on disk alone, and changes no verdict (AGT-03, CHK-06). Where any part is not
    known, it says nothing.
    """

    def __init__(self, matcher: AdvisoryMatcher, kernel: KernelCveStore) -> None:
        self.matcher = matcher
        self.kernel = kernel

    def read(self, report: ServerReport, snapshot: Snapshot) -> ServerReport:
        """The report with the exposure of each finding of the server's own packages."""
        own = [f for f in report.findings if not f.malicious and not _in_container(f)]
        kernels = [f for f in own if f.location is None and is_kernel(f.package)]
        cves = self.matcher.cves(kernels) if LOADED in snapshot.facts else {}
        read = {}
        for finding in own:
            if finding in cves:
                exposure = self._module(cves[finding], snapshot)
            else:
                exposure = _service(finding, snapshot)
            if exposure is not None:
                read[finding] = replace(finding, exposure=exposure)
        if not read:
            return report
        return replace(report, findings=tuple(read.get(f, f) for f in report.findings))

    def _module(self, cves: Sequence[str], snapshot: Snapshot) -> Exposure | None:
        """A record of several CVEs is in use if any of them is, and not in use only if none is."""
        loaded = _names(snapshot.facts[LOADED])
        blocked = _names(snapshot.facts.get(BLOCKED, ()))
        modules: set[str] = set()
        known = bool(cves)
        for cve in cves:
            found = modules_of(self.kernel.files(cve))
            known = known and found is not None
            modules |= found or set()
        if used := modules & loaded:
            return Exposure(ExposureKind.MODULE_LOADED, tuple(sorted(used)))
        if not known:
            return None
        kind = ExposureKind.MODULE_BLOCKED if modules <= blocked else ExposureKind.MODULE_NOT_LOADED
        return Exposure(kind, tuple(sorted(modules)))


def _service(finding: Finding, snapshot: Snapshot) -> Exposure | None:
    services = services_of(finding.package)
    if not services or finding.location is not None or RUNNING_SERVICES not in snapshot.facts:
        return None
    running = _names(snapshot.facts[RUNNING_SERVICES])
    if used := tuple(name for name in services if name in running):
        return Exposure(ExposureKind.SERVICE_RUNNING, used)
    return Exposure(ExposureKind.SERVICE_STOPPED, services)


def _names(value: Value) -> frozenset[str]:
    return frozenset(map(str, value)) if isinstance(value, tuple) else frozenset()


def _in_container(finding: Finding) -> bool:
    return (finding.location or "").startswith(CONTAINER)
