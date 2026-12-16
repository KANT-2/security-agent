from pydantic import BaseModel


class HostKeySummary(BaseModel):
    """A server's host key for the administrator to compare before registering it (SRV-02).

    `server_file` is where OpenSSH keeps the key on the server: `ssh-keygen -lf` prints its
    fingerprint there.
    """

    algorithm: str
    fingerprint: str
    server_file: str
