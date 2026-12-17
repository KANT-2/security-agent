from pydantic import BaseModel

from agent.results import UnknownReason


class ConnectionTest(BaseModel):
    """Whether the agent logged in to a registered server and read its system (SRV-01).

    `system` and `kernel` come from the server: show them as plain text (SEC-06). A failure has
    the reason and detail of an unknown result (CHK-04), and never the address (SEC-04).
    """

    server: str
    connected: bool
    system: str | None = None
    kernel: str | None = None
    reason: UnknownReason | None = None
    detail: str | None = None
