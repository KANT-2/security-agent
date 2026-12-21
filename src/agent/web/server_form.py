import re

from pydantic import BaseModel

from agent.servers import ServerError

# The same rule as the servers table, checked before anything connects.
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}")
ADDRESS = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:%-]{0,252}")
ACCOUNT = re.compile(r"[A-Za-z0-9._][A-Za-z0-9._-]{0,31}")


class ServerForm(BaseModel):
    """What the administrator types to register a server (SRV-01).

    No key comes from the browser, not even a path: the agent makes the server's key when it is
    saved, and the page shows only its public line (#115, WEB-01).
    """

    name: str
    address: str
    port: int = 22
    user: str

    def check(self) -> None:
        """Raise ServerError if a field cannot be used."""
        if not NAME.fullmatch(self.name):
            raise ServerError(
                "A server name is up to 63 letters, digits, dots, dashes and underscores,"
                " starting with a letter or a digit",
                code="server_name_invalid",
            )
        # An IPv6 address has two colons or more: one colon is a port after a name.
        if not ADDRESS.fullmatch(self.address) or self.address.count(":") == 1:
            raise ServerError(
                "Give a host name or an IP address, without brackets or a port",
                code="server_address_invalid",
            )
        if not 1 <= self.port <= 65535:
            raise ServerError("A port is 1 to 65535", code="server_port_invalid")
        if not ACCOUNT.fullmatch(self.user):
            raise ServerError(
                "Give the name of the scan account on the server", code="server_account_invalid"
            )
