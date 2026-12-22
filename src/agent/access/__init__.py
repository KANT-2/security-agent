"""Access to registered servers over SSH (SRV-02): read-only for checking (SEC-01).

Every command that may run on a server is defined in commands.py. Do not build commands elsewhere.
Only the collector in `snapshots` opens sessions; probes and package collectors read through the
Target it gives them (CHK-06). Nothing is installed on servers (SRV-03). Reading as root needs sudo
rules that name each command, which the administrator puts on a server if they choose (SRV-05).

WorkSession is apart from all that: as the server's work account, it runs a command an
administrator approved (REM-01), or the shell they type in themselves (REM-02). Only WorkRunner and
WorkTerminals in `remediation` open one.
"""

from agent.access import commands
from agent.access.command_result import CommandResult
from agent.access.commands import KERNEL_SETTING, SERVICE_NAME
from agent.access.container_lists import ContainerLists
from agent.access.host_key import HostKey
from agent.access.key_folder import KeyFolder
from agent.access.login_history import LoginHistory
from agent.access.operating_system import OperatingSystem
from agent.access.read_command import ReadCommand
from agent.access.root_decision import RootDecision
from agent.access.root_grant_store import RootGrantStore
from agent.access.root_reader import NO_RULE, NOT_ALLOWED, RootReader
from agent.access.root_request import RootRequest
from agent.access.secret_paths import SECRET_PATHS
from agent.access.server_state import ServerState
from agent.access.ssh_session import SshSession
from agent.access.sshd_logins import SshdLogins
from agent.access.sshd_settings import SshdSettings
from agent.access.sudo_rules import SUDO_FILE, render_sudo_rules, sudo_rules
from agent.access.target import Target
from agent.access.unlocked_keys import UnlockedKeys
from agent.access.work_output import WorkOutput
from agent.access.work_session import WorkSession
from agent.access.work_terminal import WorkTerminal

__all__ = [
    "KERNEL_SETTING",
    "NOT_ALLOWED",
    "NO_RULE",
    "SECRET_PATHS",
    "SERVICE_NAME",
    "SUDO_FILE",
    "CommandResult",
    "ContainerLists",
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
    "SshdSettings",
    "Target",
    "UnlockedKeys",
    "WorkOutput",
    "WorkSession",
    "WorkTerminal",
    "commands",
    "render_sudo_rules",
    "sudo_rules",
]
