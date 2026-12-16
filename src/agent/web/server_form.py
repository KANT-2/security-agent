import re
from pathlib import Path

from pydantic import BaseModel

from agent.servers import ServerError

# The same rule as the servers table, checked before anything connects.
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}")
ADDRESS = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:%-]{0,252}")
ACCOUNT = re.compile(r"[A-Za-z0-9._][A-Za-z0-9._-]{0,31}")


class ServerForm(BaseModel):
    """What the administrator types to register a server (SRV-01).

    The private key stays on the agent's computer: only its path is given, and the key itself
    never passes through the browser (WEB-01).
    """

    name: str
    address: str
    port: int = 22
    user: str
    key_path: str

    def checked_key_path(self) -> Path:
        """The absolute path of the key file. Raises ServerError if a field cannot be used."""
        if not NAME.fullmatch(self.name):
            raise ServerError(
                "A server name is up to 63 letters, digits, dots, dashes and underscores,"
                " starting with a letter or a digit"
            )
        # An IPv6 address has two colons or more: one colon is a port after a name.
        if not ADDRESS.fullmatch(self.address) or self.address.count(":") == 1:
            raise ServerError("Give a host name or an IP address, without brackets or a port")
        if not 1 <= self.port <= 65535:
            raise ServerError("A port is 1 to 65535")
        if not ACCOUNT.fullmatch(self.user):
            raise ServerError("Give the name of the scan account on the server")
        path = Path(self.key_path.strip()).expanduser()
        if not path.is_absolute():
            raise ServerError("Give the absolute path of the private key on the agent's computer")
        return path.resolve()
