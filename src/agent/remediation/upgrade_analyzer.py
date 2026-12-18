import logging

from agent.remediation.package_spec import is_safe_package
from agent.remediation.server_impact import ServerImpact
from agent.remediation.simulation import Simulation
from agent.remediation.simulation_outcome import SimulationOutcome
from agent.remediation.upgrade_target import UpgradeTarget
from agent.remediation.upgrade_test import UpgradeTest
from agent.remediation.upgrade_test_store import UpgradeTestStore
from agent.remediation.upgrade_tester import UpgradeTester
from agent.remediation.version_change import change_kind
from agent.results import FixStatus

logger = logging.getLogger(__name__)

REJECTED = "not tested: the package name or version has characters a package manager may not get"


class UpgradeAnalyzer:
    """Tells what upgrading each affected package to its fixed version would do (#60).

    The change is told from the versions, always. The upgrade is simulated by `tester` away from
    the servers, and nothing runs on a server (SEC-01). A simulation of the same package version
    of a release is kept in `store` and not run again. Made by code: no model takes part (AGT-03).
    """

    def __init__(self, tester: UpgradeTester, store: UpgradeTestStore | None = None) -> None:
        self.tester = tester
        self.store = store

    def test(self, impact: ServerImpact) -> UpgradeTest:
        fixed = impact.fixed_version if impact.fix is FixStatus.AVAILABLE else None
        return UpgradeTest(
            impact.server,
            impact.ecosystem,
            impact.package,
            impact.version,
            fixed,
            change_kind(impact.ecosystem, impact.version, fixed),
            self._simulation(impact, fixed),
        )

    def _simulation(self, impact: ServerImpact, fixed: str | None) -> Simulation:
        if fixed is None:
            return Simulation.unknown(f"no fixed version to test (fix: {impact.fix})")
        if not is_safe_package(impact.ecosystem, impact.package, fixed):
            return Simulation.unknown(REJECTED)
        target = UpgradeTarget(impact.ecosystem, impact.package, fixed)
        if self.store is None:
            return self.tester.simulate(target)
        if (kept := self.store.get(target)) is not None:
            return kept
        simulation = self.tester.simulate(target)
        if simulation.outcome is not SimulationOutcome.UNKNOWN:
            self._keep(self.store, target, simulation)
        return simulation

    @staticmethod
    def _keep(store: UpgradeTestStore, target: UpgradeTarget, simulation: Simulation) -> None:
        """Keep it for next time. Failing to only means it runs again."""
        try:
            store.add(target, simulation)
        except Exception as error:  # noqa: BLE001 - a cache must not hide the result.
            logger.warning("Could not keep an upgrade test (%s)", type(error).__name__)
