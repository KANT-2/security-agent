from pydantic import BaseModel

from agent.checks import CheckTrial


class CheckTrials(BaseModel):
    """The verdicts of a version, the latest on each server (SRV-04).

    `needed` tells that no administrator has tried it yet and it cannot be activated before. One
    that code ran does not count (AGT-05).
    """

    needed: bool
    trials: list[CheckTrial]
