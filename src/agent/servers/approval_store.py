from pathlib import Path

from agent.servers.server import Server


class ApprovalStore:
    """Servers on which checks written by the model may run (SRV-04)."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def approve(self, server: Server) -> None:
        """Approve a server as it is now: remember its address, user and host key."""
        raise NotImplementedError

    def revoke(self, name: str) -> None:
        """Withdraw the approval of a server. Does nothing if it is not approved."""
        raise NotImplementedError

    def is_approved(self, server: Server) -> bool:
        """False if the address, user or host key differs from what was approved."""
        raise NotImplementedError
