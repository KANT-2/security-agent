"""Read-only access to registered servers over SSH (SRV-02, SEC-01).

Every command that may run on a server is defined in commands.py. Do not build commands elsewhere.
Only the collector in `snapshots` opens sessions; probes and package collectors read through the
Target it gives them (CHK-06). Nothing is installed on servers (SRV-03), and the root read helper is
optional (SRV-05).
"""

from agent.access import commands
from agent.access.command_result import CommandResult
from agent.access.commands import SERVICE_NAME
from agent.access.host_key import HostKey
from agent.access.key_folder import KeyFolder
from agent.access.login_history import LoginHistory
from agent.access.operating_system import OperatingSystem
from agent.access.read_command import ReadCommand
from agent.access.root_decision import RootDecision
from agent.access.root_grant_store import RootGrantStore
from agent.access.root_helper import render_root_helper
from agent.access.root_reader import NO_HELPER, NOT_ALLOWED, RootReader
from agent.access.root_request import RootRequest
from agent.access.secret_paths import SECRET_PATHS
from agent.access.server_state import ServerState
from agent.access.ssh_session import SshSession
from agent.access.sshd_logins import SshdLogins
from agent.access.target import Target

__all__ = [
    "NOT_ALLOWED",
    "NO_HELPER",
    "SECRET_PATHS",
    "SERVICE_NAME",
    "CommandResult",
    "HostKey",
    "KeyFolder",
    "LoginHistory",
    "OperatingSystem",
    "ReadCommand",
    "RootDecision",
    "RootGrantStore",
    "RootReader",
    "RootRequest",
    "ServerState",
    "SshSession",
    "SshdLogins",
    "Target",
    "commands",
    "render_root_helper",
]
