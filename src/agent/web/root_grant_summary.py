from pydantic import BaseModel

from agent.access import RootDecision


class RootGrantSummary(BaseModel):
    """A saved decision on reading a file as root, with the file it applies to (SRV-05)."""

    server: str
    fact: str
    path: str
    decision: RootDecision
