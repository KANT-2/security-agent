from pydantic import BaseModel

from agent.access import RootDecision


class RootChoice(BaseModel):
    """The user's answer to reading one file as root: once, always or deny (SRV-05)."""

    decision: RootDecision
