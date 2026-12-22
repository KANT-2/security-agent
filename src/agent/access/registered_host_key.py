import asyncssh


class RegisteredHostKey(asyncssh.SSHClient):
    """Accepts a server only by its registered host key (SRV-02).

    asyncssh asks about the key a server presents, checks that the server holds its private key,
    and raises HostKeyNotVerifiable for a key refused here. The key is not given as known_hosts:
    from 2.25 asyncssh then offers only the algorithms of that key, so a server whose key changed
    type would fail the handshake unexplained instead of being a host key mismatch.
    """

    def __init__(self, registered: asyncssh.SSHKey) -> None:
        self._registered = registered

    def validate_host_public_key(
        self, host: str, addr: str, port: int, key: asyncssh.SSHKey
    ) -> bool:
        return key == self._registered
