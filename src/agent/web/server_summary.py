from pydantic import BaseModel


class ServerSummary(BaseModel):
    """A registered server, without its private key or host key (WEB-01)."""

    name: str
    user: str
    address: str
    port: int
    # The public line for the scan account's authorized_keys, for a key the agent made (#115).
    # None for a key given by path on the command line: its owner already has the public half.
    authorized_key: str | None = None
