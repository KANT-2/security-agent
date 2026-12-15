from dataclasses import dataclass

from agent.checks.activation_state import ActivationState
from agent.checks.check_error import CheckError


@dataclass(frozen=True)
class Activation:
    """Where one version of a check takes part in scheduled verdicts (SRV-04).

    `servers` lists the servers for SOME_SERVERS and is empty otherwise. A version written by an
    administrator is on ALL_SERVERS from the start.
    """

    state: ActivationState = ActivationState.DRAFT
    servers: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if (self.state is ActivationState.SOME_SERVERS) != bool(self.servers):
            raise CheckError(f"Servers are listed only for {ActivationState.SOME_SERVERS}")

    def __str__(self) -> str:
        if self.state is ActivationState.ALL_SERVERS:
            return "active on all servers"
        if self.state is ActivationState.SOME_SERVERS:
            return f"active on {', '.join(self.servers)}"
        return str(self.state)
