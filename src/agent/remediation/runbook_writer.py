import re
from dataclasses import replace

from agent.remediation.impact import Impact
from agent.remediation.package_manager import PackageManager
from agent.remediation.package_spec import is_safe_package
from agent.remediation.registry import package_manager
from agent.remediation.restart import Restart
from agent.remediation.runbook import Runbook
from agent.remediation.runbook_step import RunbookStep
from agent.remediation.server_impact import ServerImpact
from agent.remediation.upgrade_analyzer import UpgradeAnalyzer
from agent.results import FixStatus

# What stands in a command for a value from the server that may not go into one (SEC-06).
PACKAGE_PLACEHOLDER = "<check the package name>"
VERSION_PLACEHOLDER = "<check the version>"
UNSAFE = (
    "The package name or a version from the server has characters a command may not hold, so a"
    " placeholder stands in its place: check it on the server."
)
NO_FIX = (
    "No fixed version is available yet, so there is nothing to upgrade to. Look for a"
    " mitigation: the advisory's workaround, turning off the affected feature, or limiting who"
    " can reach it."
)
PRO_ONLY = (
    "The fix is only in Ubuntu Pro. Attach the server to Ubuntu Pro (`sudo pro attach`) to get"
    " it, or look for a mitigation."
)
NO_MANAGER = "No commands are known for {ecosystem}: upgrade it to {version} as it was installed."
# Names that may stand in Markdown and commands as they are: registered names, ids and services.
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@:+-]*")
# A location of a language package that may be shown as it is: a plain absolute path.
_PATH = re.compile(r"/[A-Za-z0-9._@+/-]*")


class RunbookWriter:
    """Writes the runbook of a vulnerability for each affected server (#61).

    Code makes every command from the impact (#59) and the upgrade test (#60). No model takes
    part, and the agent runs none of it (AGT-02, AGT-03). Values from servers go into commands
    only if they pass is_safe_package; otherwise a placeholder stands in their place (SEC-06).
    """

    def __init__(self, upgrades: UpgradeAnalyzer) -> None:
        self.upgrades = upgrades

    def write(self, impact: Impact) -> list[Runbook]:
        """A runbook for each server the vulnerability affects, by server name."""
        servers = sorted({s.server for s in impact.servers})
        return [self.write_for(impact, server) for server in servers]

    def write_for(self, impact: Impact, server: str) -> Runbook:
        """The runbook of one server. Raises LookupError if the vulnerability does not affect it."""
        found = [s for s in impact.servers if s.server == server]
        if not found:
            raise LookupError(f"{impact.advisory_id} does not affect {server}")
        steps = tuple(self._step(s) for s in found)
        restart, notes = _restart(found)
        advisory = impact.advisory_id if _NAME.fullmatch(impact.advisory_id) else "the advisory"
        name = server if _NAME.fullmatch(server) else "<server>"
        check = (
            f"After the upgrade and restart, run `vuln-agent scan {name}` and check that"
            f" {advisory} is no longer listed for {name}."
        )
        return Runbook(impact.advisory_id, server, steps, restart, notes, check)

    def _step(self, found: ServerImpact) -> RunbookStep:
        test = self.upgrades.test(found)
        base = RunbookStep(
            found.package,
            found.ecosystem,
            found.version,
            found.fixed_version,
            found.fix,
            test,
        )
        if found.fix is FixStatus.UBUNTU_PRO_ONLY:
            return _with(base, notes=(PRO_ONLY,))
        if found.fix is not FixStatus.AVAILABLE or not found.fixed_version:
            return _with(base, notes=(NO_FIX,))
        manager = package_manager(found.ecosystem)
        if manager is None:
            note = NO_MANAGER.format(ecosystem=found.ecosystem, version=found.fixed_version)
            return _with(base, notes=(note,))
        return _commands(base, manager, found)


def _commands(base: RunbookStep, manager: PackageManager, found: ServerImpact) -> RunbookStep:
    ecosystem, fixed = found.ecosystem, found.fixed_version or ""
    package = found.package
    safe = is_safe_package(ecosystem, package, fixed)
    previous_safe = is_safe_package(ecosystem, package, found.version)
    name = package if safe else PACKAGE_PLACEHOLDER
    version = fixed if safe else VERSION_PLACEHOLDER
    previous = found.version if previous_safe else VERSION_PLACEHOLDER
    notes = tuple(n.format(package=name, version=version, previous=previous) for n in manager.notes)
    if not (safe and previous_safe):
        notes = (UNSAFE, *notes)
    if found.location and _PATH.fullmatch(found.location):
        notes = (f"Installed at {found.location}.", *notes)
    return _with(
        base,
        upgrade=manager.commands(manager.upgrade, name, version, previous),
        verify=manager.commands(manager.verify, name, version, previous),
        rollback=manager.commands(manager.rollback, name, version, previous),
        notes=notes,
    )


def _restart(found: list[ServerImpact]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """The restart commands and notes of a server's packages, each once."""
    commands: list[str] = []
    notes: list[str] = []

    def add(items: list[str], item: str) -> None:
        if item not in items:
            items.append(item)

    for impact in found:
        match impact.restart:
            case Restart.REBOOT:
                add(notes, "Reboot in a maintenance window: the new kernel runs only after it.")
                add(commands, "sudo reboot")
                add(commands, "uname -r")
            case Restart.SERVICES:
                services = [s.name for s in impact.services if _NAME.fullmatch(s.name)]
                for service in services:
                    add(commands, f"sudo systemctl restart {service}")
                    add(commands, f"systemctl is-active {service}")
                if not services:
                    add(notes, f"Restart the services of {impact.package}: none could be read.")
            case Restart.LIBRARY_USERS:
                manager = package_manager(impact.ecosystem)
                add(notes, f"Restart every service that loaded the old {impact.package}.")
                if manager is not None and manager.restart_check:
                    add(notes, f"`{manager.restart_check}` lists them.")
            case Restart.APPLICATION:
                add(notes, f"Restart the application that uses {impact.package}.")
            case _:
                add(notes, f"Check which services use {impact.package}, and restart them.")
    return tuple(commands), tuple(notes)


def _with(step: RunbookStep, **changes: tuple[str, ...]) -> RunbookStep:
    return replace(step, **changes)
