from dataclasses import dataclass

from agent.access.root_reader import RootReader
from agent.access.ssh_session import SshSession
from agent.servers import Server


@dataclass(frozen=True)
class Target:
    """One server during a scan, with the ways to read from it."""

    server: Server
    session: SshSession
    root: RootReader
