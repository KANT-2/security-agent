from dataclasses import dataclass
from datetime import datetime

from agent.packages import InstalledPackage
from agent.remediation.restart import Restart
from agent.remediation.service_state import ServiceState
from agent.results import Exposure, FixStatus, Severity, Unknown


@dataclass(frozen=True)
class ServerImpact:
    """How one vulnerability affects one server, from its findings and snapshot alone (#59).

    The server is named by its registered name, never its address (SEC-04).

    - `advisory_id`: the OSV record the package was found by.
    - `found_at`: when the snapshot its version comes from was collected. When the latest snapshot
      did not read the package, it is older than `collected_at` and an unknown says so.
    - `collected_at`: when the latest snapshot, which the services and kernels come from, was
      collected, or None without one.
    - `services`: the related services that could be read. `unknowns` says what could not be, and
      why: a server with unknowns is not one that has no service affected (CHK-04).
    - `reboot_pending`: for a kernel, whether a newer kernel is installed and waits for a reboot.
      None when that is not known, or for any other package.
    - `suppressed`: an administrator suppressed the advisory on this server (AGT-04). It still
      counts; screens show it apart.
    - `severity`: how bad the data says it is, or what an administrator lowered it to here (#39).
    - `exposure`: whether what it is in runs there, when it was last judged (#99).
    - `binaries`: for a package of the distribution, all that its package manager has installed, or
      None if the snapshot does not have them (#209).
    """

    server: str
    ecosystem: str
    package: str
    version: str
    fix: FixStatus
    fixed_version: str | None
    location: str | None
    restart: Restart
    advisory_id: str = ""
    found_at: datetime | None = None
    collected_at: datetime | None = None
    services: tuple[ServiceState, ...] = ()
    unknowns: tuple[Unknown, ...] = ()
    reboot_pending: bool | None = None
    suppressed: bool = False
    severity: Severity | None = None
    exposure: Exposure | None = None
    binaries: tuple[InstalledPackage, ...] | None = None
