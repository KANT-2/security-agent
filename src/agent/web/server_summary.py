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
    # Whether scheduled scans may read sshd's authentication records as root, to
    # tell whether a snapshot can still be trusted (SRV-05, CHK-06). None until decided.
    sshd_logins: RootDecision | None = None
    # Whether scans may read the settings sshd uses as root (CHK-01, SRV-05).
    # None until decided.
    sshd_settings: RootDecision | None = None
    # Whether scans may read the package lists of running containers as root (CHK-07, SRV-05).
    # None until decided.
    containers: RootDecision | None = None
    # Whether scans may look for library names as root where the scan account cannot (VUL-03, SRV-05).
    # None until decided.
    libraries: RootDecision | None = None
