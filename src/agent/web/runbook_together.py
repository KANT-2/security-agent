from typing import Literal

from pydantic import BaseModel

from agent.remediation import SimulationOutcome


class RunbookTogether(BaseModel):
    """Whether the fixed version can be had together with the server's other packages (#209).

    Told in a test container from their names, never on the server. `removed` are the server's
    packages that would go, and `left_out` how many of them the test's repositories do not have, so
    nothing is known of those. `untested` or else `reason` says why the outcome is unknown.
    """

    outcome: SimulationOutcome
    untested: Literal["not_run"] | None
    reason: str
    removed: list[str]
    left_out: int
