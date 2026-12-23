import re
from dataclasses import replace

from agent.packages import CONTAINER
from agent.remediation.change_kind import ChangeKind
from agent.remediation.each_place import each_place
from agent.remediation.impact import Impact
from agent.remediation.package_manager import PackageManager
from agent.remediation.package_spec import is_safe_package
from agent.remediation.registry import package_manager
from agent.remediation.remediation_error import RemediationError
from agent.remediation.restart import Restart
from agent.remediation.runbook import Runbook
from agent.remediation.runbook_step import RunbookStep
from agent.remediation.server_impact import ServerImpact
from agent.remediation.simulation import Simulation
from agent.remediation.upgrade_analyzer import UpgradeAnalyzer
from agent.remediation.upgrade_test import UpgradeTest
from agent.results import FixStatus

# What a runbook's text shows for a value from a server that may not be shown as it is (SEC-06).
# Never in a command: a value that may not go into one leaves the command out instead.
PACKAGE_PLACEHOLDER = "[check the package name]"
VERSION_PLACEHOLDER = "[check the version]"
UNSAFE = (
    "The package name or the fixed version has characters a command may not hold, so no command"
    " was made: check the package on the server, and upgrade it yourself."
)
UNSAFE_PREVIOUS = (
    "The installed version has characters a command may not hold, so no rollback command was"
    " made: note the installed version on the server before upgrading."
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
# Findings from NVD (#108): the fix is upstream's, and the package came from another repository.
UPSTREAM = (
    "NVD gives {version} as the first version fixed upstream. The repository the package came"
    " from may not have it yet: upgrade from that repository once it does, as the package was"
    " installed. Until then, look for a mitigation."
)
# The same for a program installed by hand (#199), which no repository upgrades.
BY_HAND = (
    "NVD gives {version} as the first version fixed upstream. No package manager installed this"
    " program: install that version or a newer one the way it was installed, and keep its settings"
    " and data."
)
NO_RANGE = (
    "NVD gives no version range for this vulnerability, so every version is taken as affected."
    " Check the vendor's advisory for the fixed version, or look for a mitigation."
)
NO_MANAGER = "No commands are known for {ecosystem}: upgrade it to {version} as it was installed."
# Packages compiled into a program (VUL-03): nothing on the server can upgrade them in place.
COMPILED = (
    "It is compiled into a program, so nothing on the server can upgrade it alone: install a newer"
    " release of the program, or rebuild it with {package} {version} or newer."
)
COMPILED_GO = (
    "It is Go's standard library, compiled into the program: install a newer release of the program,"
    " or rebuild it with Go {version} or newer."
)
# Packages in a container (#200): what is upgraded in a running one is lost with it.
IN_IMAGE = (
    "It is in a container, so nothing on the server can upgrade it: get or build an image with"
    " {package} {version} or newer, and create the container again from it. An upgrade inside the"
    " running container is lost when the container is created again."
)
IN_IMAGE_REMOVE = (
    "It is in a container: build the image without it, and create the container again from that"
    " image."
)
_COMPILED = frozenset({"Go", "crates.io"})
# A malicious package is removed, never upgraded or rolled back to (#136).
MALICIOUS_NOT_TESTED = "not tested: a malicious package is removed, not upgraded"
REMOVE_NOTES = (
    (
        "Remove it wherever it is declared too: requirements, package.json, lock files and images."
        " Otherwise the next install or deploy brings it back."
    ),
    "The verify command should list nothing once it is removed.",
)
UNSAFE_REMOVE = (
    "The package name has characters a command may not hold, so no command was made: find the"
    " package on the server, and remove it yourself."
)
NO_REMOVER = "No commands are known for {ecosystem}: remove it as it was installed."
RESPONSE = (
    (
        "Treat the server as compromised: the package's code may already have run with the rights of"
        " what installed or loaded it."
    ),
    (
        "Rotate every secret that code could read: API keys, tokens, passwords and keys in the"
        " application's environment and files, and the credentials of whoever installed it."
    ),
    (
        "Look for what it may have left: unknown processes, cron jobs, systemd units, SSH"
        " authorized_keys, and connections to unknown hosts."
    ),
    "If anything is found, or it cannot be ruled out, rebuild the server from a known good image.",
    "Find how it came in, such as a dependency or a mistyped name, so it is not installed again.",
)
# Names that may stand in Markdown and commands as they are: registered names, ids and services.
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@:+-]*")
# A package or version from a server that may be shown in text: one word, without Markdown code.
_SHOWN = re.compile(r"[A-Za-z0-9@~_][A-Za-z0-9._@:+/~^!-]*")
_ECOSYSTEM = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._:+-]*")
# A location of a language package that may be shown as it is: a plain absolute path. A jar inside
# a Java archive is at <archive>!/<path in it> (JavaCollector).
_CONTAINER = re.compile(
    re.escape(CONTAINER) + r"[A-Za-z0-9][A-Za-z0-9_.-]*(?: \([A-Za-z0-9_./:@-]+\))?"
)
_PATH = re.compile(r"/[A-Za-z0-9._@+/!-]*")


class RunbookWriter:
    """Writes the runbook of a vulnerability for each affected server (#61).

    Code makes every command from the impact (#59) and the upgrade test (#60). No model takes
    part, and the agent runs none of it (AGT-02, AGT-03). Values from servers go into commands
    only if they pass is_safe_package, or the command is left out; in text, a value that is not
    one plain word shows as a placeholder (SEC-06). A malicious package gets commands that remove
    it and steps for a compromised server, never an upgrade.
    """

    def __init__(self, upgrades: UpgradeAnalyzer) -> None:
        self.upgrades = upgrades

    def write(self, impact: Impact) -> list[Runbook]:
        """A runbook for each server the vulnerability affects, by server name."""
        servers = sorted({s.server for s in impact.servers})
        return [self.write_for(impact, server) for server in servers]

    def write_for(self, impact: Impact, server: str) -> Runbook:
        """The runbook of one server.

        Raises RemediationError if the vulnerability does not affect it.
        """
        found = each_place(s for s in impact.servers if s.server == server)
        if not found:
            raise RemediationError(f"{impact.advisory_id} does not affect {server}")
        advisory = impact.advisory_id if _NAME.fullmatch(impact.advisory_id) else "the advisory"
        name = server if _NAME.fullmatch(server) else "<server>"
        if impact.malicious:
            steps = tuple(_removal(s) for s in found)
            restart: tuple[str, ...] = ()
            notes = tuple(
                f"Restart or stop what loaded {_package(s)}: its code runs until then."
                for s in found
            )
            done = "After removing it"
        else:
            steps = tuple(self._step(s) for s in found)
            restart, notes = _restart(found)
            done = "After the upgrade and restart"
        check = (
            f"{done}, run `vuln-agent scan {name}` and check that {advisory} is no longer listed"
            f" for {name}."
        )
        response = RESPONSE if impact.malicious else ()
        return Runbook(
            impact.advisory_id,
            server,
            steps,
            restart,
            notes,
            check,
            malicious=impact.malicious,
            response=response,
        )

    def _step(self, found: ServerImpact) -> RunbookStep:
        base = _shown(found, self.upgrades.test(found))
        if _in_container(found) and base.fixed_version:
            note = IN_IMAGE.format(package=base.package, version=base.fixed_version)
            return _with(base, notes=(*_installed_at(found), note))
        if found.fix is FixStatus.UBUNTU_PRO_ONLY:
            return _with(base, notes=(PRO_ONLY,))
        if found.fix is FixStatus.UPSTREAM and base.fixed_version and found.location:
            note = BY_HAND.format(version=base.fixed_version)
            return _with(base, notes=(*_installed_at(found), note))
        if found.fix is FixStatus.UPSTREAM and base.fixed_version:
            return _with(base, notes=(UPSTREAM.format(version=base.fixed_version),))
        if found.fix is FixStatus.NO_RANGE:
            return _with(base, notes=(NO_RANGE,))
        if found.fix is not FixStatus.AVAILABLE or not found.fixed_version:
            return _with(base, notes=(NO_FIX,))
        manager = package_manager(found.ecosystem, found.package)
        if found.ecosystem in _COMPILED:
            return _with(base, notes=(*_installed_at(found), _compiled(base)))
        if manager is None:
            # Without commands the place is all there is to go on, such as the jar inside a
            # Spring Boot jar that holds the library.
            note = NO_MANAGER.format(ecosystem=base.ecosystem, version=base.fixed_version)
            return _with(base, notes=(*_installed_at(found), note))
        return _commands(base, manager, found)


def _shown(found: ServerImpact, test: UpgradeTest) -> RunbookStep:
    """A step whose package, versions and ecosystem may be shown in Markdown as they are."""
    fixed = found.fixed_version
    return RunbookStep(
        _package(found),
        found.ecosystem if _ECOSYSTEM.fullmatch(found.ecosystem) else "[check the ecosystem]",
        _version(found.version),
        _version(fixed) if fixed else None,
        found.fix,
        test,
    )


def _compiled(base: RunbookStep) -> str:
    standard = (base.ecosystem, base.package) == ("Go", "stdlib")
    note = COMPILED_GO if standard else COMPILED
    return note.format(package=base.package, version=base.fixed_version)


def _installed_at(found: ServerImpact) -> tuple[str, ...]:
    """The note on where a language package is, when its place may be shown as it is."""
    if found.location and (_PATH.fullmatch(found.location) or _in_named_container(found)):
        return (f"Installed at {found.location}.",)
    return ()


def _in_container(found: ServerImpact) -> bool:
    return found.location is not None and found.location.startswith(CONTAINER)


def _in_named_container(found: ServerImpact) -> bool:
    return found.location is not None and _CONTAINER.fullmatch(found.location) is not None


def _package(found: ServerImpact) -> str:
    return found.package if _SHOWN.fullmatch(found.package) else PACKAGE_PLACEHOLDER


def _version(version: str) -> str:
    return version if _SHOWN.fullmatch(version) else VERSION_PLACEHOLDER


def _commands(base: RunbookStep, manager: PackageManager, found: ServerImpact) -> RunbookStep:
    ecosystem, package, fixed = found.ecosystem, found.package, found.fixed_version or ""
    notes = tuple(
        n.format(package=base.package, version=base.fixed_version, previous=base.installed_version)
        for n in manager.notes
    )
    notes = (*_installed_at(found), *notes)
    if not is_safe_package(ecosystem, package, fixed):
        return _with(base, notes=(UNSAFE, *notes))
    previous = found.version
    rollback = manager.commands(manager.rollback, package, fixed, previous)
    if not is_safe_package(ecosystem, package, previous):
        rollback, notes = (), (UNSAFE_PREVIOUS, *notes)
    return _with(
        base,
        upgrade=manager.commands(manager.upgrade, package, fixed, previous),
        verify=manager.commands(manager.verify, package, fixed, previous),
        rollback=rollback,
        notes=notes,
    )


def _removal(found: ServerImpact) -> RunbookStep:
    """The step that removes a malicious package. Nothing is simulated: there is no upgrade."""
    test = UpgradeTest(
        found.server,
        found.ecosystem,
        found.package,
        found.version,
        None,
        ChangeKind.UNKNOWN,
        Simulation.unknown(MALICIOUS_NOT_TESTED),
    )
    base = _shown(found, test)
    notes = _installed_at(found)
    if _in_container(found):
        return _with(base, notes=(*notes, IN_IMAGE_REMOVE))
    manager = package_manager(found.ecosystem, found.package)
    if manager is None:
        return _with(base, notes=(*notes, NO_REMOVER.format(ecosystem=base.ecosystem)))
    # The version is not in the remove commands, but must still be one a command could hold.
    if not is_safe_package(found.ecosystem, found.package, "0"):
        return _with(base, notes=(*notes, UNSAFE_REMOVE))
    return _with(
        base,
        remove=manager.commands(manager.remove, found.package, "", ""),
        verify=manager.commands(manager.verify, found.package, "", ""),
        notes=(*notes, *REMOVE_NOTES),
    )


def _restart(found: list[ServerImpact]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """The restart commands and notes of a server's packages, each once."""
    commands: list[str] = []
    notes: list[str] = []

    def add(items: list[str], item: str) -> None:
        if item not in items:
            items.append(item)

    for impact in found:
        package = _package(impact)
        if _in_container(impact):
            add(notes, f"Create each container again from an image with the new {package}.")
            continue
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
                    add(notes, f"Restart the services of {package}: none could be read.")
            case Restart.LIBRARY_USERS:
                manager = package_manager(impact.ecosystem, impact.package)
                add(notes, f"Restart every service that loaded the old {package}.")
                if manager is not None and manager.restart_check:
                    add(notes, f"`{manager.restart_check}` lists them.")
            case Restart.APPLICATION:
                add(notes, f"Restart the application that uses {package}.")
            case _:
                add(notes, f"Check which services use {package}, and restart them.")
    return tuple(commands), tuple(notes)


def _with(step: RunbookStep, **changes: tuple[str, ...]) -> RunbookStep:
    return replace(step, **changes)
