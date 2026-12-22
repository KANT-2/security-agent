from dataclasses import dataclass

from agent.remediation.held_back import HeldBack
from agent.remediation.registry import BINARY_PACKAGE, package_manager
from agent.remediation.runbook import Runbook
from agent.remediation.runbook_command_kind import RunbookCommandKind


@dataclass(frozen=True)
class RunbookCommand:
    """One command of a runbook as an administrator can run it from the page (REM-01).

    `text` is made by code from the runbook's command, changed only so that nothing waits for an
    answer: approved commands have no input. With `held` it is the runbook's own command, to read
    and copy. `step` is the position of its package in the runbook, or None for a restart.
    """

    kind: RunbookCommandKind
    text: str
    step: int | None = None
    package: str = ""
    held: HeldBack | None = None

    def reason(self, advisory_id: str) -> str:
        """What the record says the command was for."""
        return " ".join(filter(None, (f"{advisory_id}: {self.kind}", self.package)))


def runbook_commands(runbook: Runbook) -> list[RunbookCommand]:
    """The commands of a runbook, in the order an administrator goes through them."""
    commands = []
    for number, step in enumerate(runbook.steps):
        manager = package_manager(step.ecosystem)
        for kind, texts in (
            (RunbookCommandKind.UPGRADE, step.upgrade),
            (RunbookCommandKind.REMOVE, step.remove),
            (RunbookCommandKind.VERIFY, step.verify),
            (RunbookCommandKind.ROLLBACK, step.rollback),
        ):
            for text in texts:
                held = None
                if manager is None or manager.in_project:
                    held = HeldBack.PROJECT
                elif kind is RunbookCommandKind.REMOVE:
                    held = HeldBack.REMOVAL
                elif BINARY_PACKAGE in text:
                    held = HeldBack.FILL_IN
                if held is None and manager is not None:
                    text = _unasked(text, manager.unasked)
                commands.append(RunbookCommand(kind, text, number, step.package, held))
    for text in runbook.restart:
        commands.append(RunbookCommand(RunbookCommandKind.RESTART, _unasked(text)))
    return commands


def _unasked(command: str, changes: tuple[tuple[str, str], ...] = ()) -> str:
    """The same command, asking nothing. Only its beginning is changed, never a value in it.

    A command on the packages it finds begins after `packages=$(...); `.
    """
    find = ""
    if command.startswith("packages=$("):
        find, _, command = command.partition("; sudo ")
        find, command = f"{find}; ", f"sudo {command}"
    sudo, rest = "", command
    if command.startswith("sudo "):
        sudo, rest = "sudo -n ", command.removeprefix("sudo ")
    for before, after in changes:
        if rest.startswith(before):
            rest = after + rest.removeprefix(before)
            break
    return find + sudo + rest
