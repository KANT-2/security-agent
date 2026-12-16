from dataclasses import dataclass

from agent.checks.activation_state import ActivationState
from agent.checks.check_error import CheckError


@dataclass(frozen=True)
class Activation:
    """Where one version of a check takes part in scheduled verdicts (SRV-04).

    `servers` lists the servers it is ACTIVE on and is empty otherwise. A version written by an
    administrator needs no activation: it is ACTIVE on every registered server, later ones too.
    """

    state: ActivationState = ActivationState.DRAFT
    servers: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.servers and self.state is not ActivationState.ACTIVE:
            raise CheckError(f"Servers are listed only for {ActivationState.ACTIVE}")

    def __str__(self) -> str:
        if self.state is ActivationState.ACTIVE:
            return f"active on {', '.join(self.servers) or 'no server'}"
        return str(self.state)
