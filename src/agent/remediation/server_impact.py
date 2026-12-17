from dataclasses import dataclass
from datetime import datetime

from agent.remediation.restart import Restart
from agent.remediation.service_state import ServiceState
from agent.results import FixStatus, Unknown


@dataclass(frozen=True)
class ServerImpact:
    """How one vulnerability affects one server, from its findings and snapshot alone (#59).

    The server is named by its registered name, never its address (SEC-04).

    - `collected_at`: when the snapshot these facts come from was collected, or None without one.
    - `services`: the related services that could be read. `unknowns` says what could not be, and
      why: a server with unknowns is not one that has no service affected (CHK-04).
    - `reboot_pending`: for a kernel, whether a newer kernel is installed and waits for a reboot.
      None when that is not known, or for any other package.
    - `suppressed`: an administrator suppressed the advisory on this server (AGT-04). It still
      counts; screens show it apart.
    """

    server: str
    ecosystem: str
    package: str
    version: str
    fix: FixStatus
    fixed_version: str | None
    location: str | None
    restart: Restart
    collected_at: datetime | None = None
    services: tuple[ServiceState, ...] = ()
    unknowns: tuple[Unknown, ...] = ()
    reboot_pending: bool | None = None
    suppressed: bool = False
