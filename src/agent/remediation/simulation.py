from dataclasses import dataclass
from datetime import datetime

from agent.remediation.simulation_outcome import SimulationOutcome


@dataclass(frozen=True)
class Simulation:
    """A simulated upgrade in an isolated test environment, never on the server (#60, SEC-01).

    `installed`, `upgraded` and `removed` name the packages that would change along with it, as
    the package manager reported. `reason` says why it failed or is unknown. `image` is the test
    environment, and `tested_at` when it ran; both are empty when nothing ran.

    Tested together with a server's packages (#209), `removed` names only those of the server, and
    `left_out` those the environment's repositories do not have, so it tells nothing of them.
    """

    outcome: SimulationOutcome
    installed: tuple[str, ...] = ()
    upgraded: tuple[str, ...] = ()
    removed: tuple[str, ...] = ()
    reason: str = ""
    image: str = ""
    tested_at: datetime | None = None
    left_out: tuple[str, ...] = ()

    @classmethod
    def unknown(cls, reason: str) -> "Simulation":
        return cls(SimulationOutcome.UNKNOWN, reason=reason)
