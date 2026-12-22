from typing import Literal

from pydantic import BaseModel

from agent.remediation import ChangeKind, Restart, ServiceState, SimulationOutcome
from agent.results import Unknown
from agent.web.runbook_together import RunbookTogether


class RunbookEffect(BaseModel):
    """What fixing one package touches on its server, told by code (#209, AGT-03).

    `installed`, `upgraded` and `removed` are the packages a simulated upgrade changed along with
    it, on a new system of the release and not on the server. When `outcome` is unknown, `untested`
    or else `reason` says why: empty lists then mean nothing (CHK-04). `unknowns` are the services,
    processes and kernels that could not be told. `together` is None for what is no package of the
    distribution, has no fix, or is a kernel.
    """

    change: ChangeKind
    outcome: SimulationOutcome
    untested: Literal["no_fix", "not_run"] | None
    reason: str
    installed: list[str]
    upgraded: list[str]
    removed: list[str]
    together: RunbookTogether | None
    restart: Restart
    services: list[ServiceState]
    reboot_pending: bool | None
    unknowns: list[Unknown]
