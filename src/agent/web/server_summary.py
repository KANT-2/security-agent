from pydantic import BaseModel


class ServerSummary(BaseModel):
    """A registered server, without its key or host key (WEB-01)."""

    name: str
    user: str
    address: str
    port: int
