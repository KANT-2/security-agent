from pydantic import BaseModel

from agent.access import RootDecision


class ServerSummary(BaseModel):
    """A registered server, without its private key or host key (WEB-01)."""

    name: str
    user: str
    address: str
    port: int
    # The public line for the scan account's authorized_keys, for a key the agent made (#115).
    # None for a key given by path on the command line: its owner already has the public half.
    authorized_key: str | None = None
    # Whether scheduled scans may read sshd's authentication records through the read helper, to
    # tell whether a snapshot can still be trusted (SRV-05, CHK-06). None until decided.
    sshd_logins: RootDecision | None = None
