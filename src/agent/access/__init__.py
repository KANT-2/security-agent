"""Read-only access to registered servers over SSH (SRV-02, SEC-01).

Every command that may run on a server is defined in commands.py. Do not build commands elsewhere.
Reading files as root (SRV-05) and restricting the SSH key (SRV-03) are still proposals.
"""

from agent.access.command_result import CommandResult
from agent.access.host_key import HostKey
from agent.access.operating_system import OperatingSystem
from agent.access.read_command import ReadCommand
from agent.access.root_decision import RootDecision
from agent.access.root_grant_store import RootGrantStore
from agent.access.root_helper import render_root_helper
from agent.access.root_reader import RootReader
from agent.access.root_request import RootRequest
from agent.access.ssh_session import SshSession
from agent.access.target import Target

__all__ = [
    "CommandResult",
    "HostKey",
    "OperatingSystem",
    "ReadCommand",
    "RootDecision",
    "RootGrantStore",
    "RootReader",
    "RootRequest",
    "SshSession",
    "Target",
    "render_root_helper",
]
