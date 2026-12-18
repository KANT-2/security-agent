from dataclasses import dataclass

from agent.remediation.upgrade_test import UpgradeTest
from agent.results import FixStatus


@dataclass(frozen=True)
class RunbookStep:
    """How to fix one package of one server, made by code (#61).

    `upgrade` is empty when there is no fixed version to upgrade to: `notes` then says what to do
    instead. `test` is what the upgrade would change (#60).
    """

    package: str
    ecosystem: str
    installed_version: str
    fixed_version: str | None
    fix: FixStatus
    test: UpgradeTest
    upgrade: tuple[str, ...] = ()
    verify: tuple[str, ...] = ()
    rollback: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()
