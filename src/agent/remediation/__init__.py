"""What it takes to fix what was found: impact, upgrade tests and runbooks (#34).

Impact and runbooks are made by code from stored findings and snapshots, and connect to no server
(AGT-02, SEC-01). WorkRunner is apart from them: it runs the commands an administrator approved
one by one, with the server's work account (REM-01), and WorkTerminals the shells they type in
themselves (REM-02).
"""

from agent.remediation.change_kind import ChangeKind
from agent.remediation.command_text import check_command, has_long_gap, unusual_characters
from agent.remediation.container_runtime import ContainerRuntime
from agent.remediation.container_upgrade_tester import ContainerUpgradeTester
from agent.remediation.each_place import each_place
from agent.remediation.held_back import HeldBack
from agent.remediation.impact import Impact
from agent.remediation.impact_analyzer import ImpactAnalyzer
from agent.remediation.impact_text import format_impact
from agent.remediation.no_upgrade_tester import NOT_IN_CONVERSATION, NoUpgradeTester
from agent.remediation.package_fix import PackageFix
from agent.remediation.package_manager import PackageManager
from agent.remediation.package_spec import is_safe_package
from agent.remediation.registry import package_manager, upgrade_tester
from agent.remediation.remediation import Remediation
from agent.remediation.remediation_error import RemediationError
from agent.remediation.restart import Restart
from agent.remediation.runbook import Runbook
from agent.remediation.runbook_command import RunbookCommand, runbook_commands
from agent.remediation.runbook_command_kind import RunbookCommandKind
from agent.remediation.runbook_step import RunbookStep
from agent.remediation.runbook_writer import RunbookWriter
from agent.remediation.server_impact import ServerImpact
from agent.remediation.service_state import ServiceState
from agent.remediation.simulation import Simulation
from agent.remediation.simulation_outcome import SimulationOutcome
from agent.remediation.terminal_end import TerminalEnd
from agent.remediation.terminal_log import TerminalLog
from agent.remediation.upgrade_analyzer import UpgradeAnalyzer
from agent.remediation.upgrade_target import UpgradeTarget
from agent.remediation.upgrade_test import UpgradeTest
from agent.remediation.upgrade_test_store import UpgradeTestStore
from agent.remediation.upgrade_tester import UpgradeTester
from agent.remediation.work_command import WorkCommand
from agent.remediation.work_command_state import WorkCommandState
from agent.remediation.work_command_store import WorkCommandStore
from agent.remediation.work_result import WorkResult
from agent.remediation.work_runner import MOST_SENT, WorkRunner
from agent.remediation.work_terminals import WorkTerminals

__all__ = [
    "MOST_SENT",
    "NOT_IN_CONVERSATION",
    "ChangeKind",
    "ContainerRuntime",
    "ContainerUpgradeTester",
    "HeldBack",
    "Impact",
    "ImpactAnalyzer",
    "NoUpgradeTester",
    "PackageFix",
    "PackageManager",
    "Remediation",
    "RemediationError",
    "Restart",
    "Runbook",
    "RunbookCommand",
    "RunbookCommandKind",
    "RunbookStep",
    "RunbookWriter",
    "ServerImpact",
    "ServiceState",
    "Simulation",
    "SimulationOutcome",
    "TerminalEnd",
    "TerminalLog",
    "UpgradeAnalyzer",
    "UpgradeTarget",
    "UpgradeTest",
    "UpgradeTestStore",
    "UpgradeTester",
    "WorkCommand",
    "WorkCommandState",
    "WorkCommandStore",
    "WorkResult",
    "WorkRunner",
    "WorkTerminals",
    "check_command",
    "each_place",
    "format_impact",
    "has_long_gap",
    "is_safe_package",
    "package_manager",
    "runbook_commands",
    "unusual_characters",
    "upgrade_tester",
]
