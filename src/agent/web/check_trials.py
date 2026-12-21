from pydantic import BaseModel

from agent.checks import CheckTrial


class CheckTrials(BaseModel):
    """What administrators saw of a version, the latest on each server (SRV-04).

    `needed` tells that nobody has yet and it cannot be activated before.
    """

    needed: bool
    trials: list[CheckTrial]
