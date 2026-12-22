import logging
from dataclasses import replace

from agent.advisories import NVD
from agent.ecosystems import DistroEcosystem, get_ecosystem
from agent.packages import is_kernel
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
NO_BINARIES = "not tested: the last snapshot does not name the installed packages; scan again"
NOT_NAMED = "not tested: the last snapshot does not name the packages to upgrade"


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
            self._together(impact, fixed),
        )

    def _together(self, impact: ServerImpact, fixed: str | None) -> Simulation | None:
        """Whether the fixed version can be had together with the server's other packages (#209)."""
        distro = impact.ecosystem != NVD and isinstance(
            get_ecosystem(impact.ecosystem), DistroEcosystem
        )
        if fixed is None or not distro or impact.location or is_kernel(impact.package):
            return None
        if impact.binaries is None:
            return Simulation.unknown(NO_BINARIES)
        binaries = sorted({each.name for each in impact.binaries if each.source == impact.package})
        others = sorted({each.name for each in impact.binaries} - set(binaries))
        if not binaries or not others:
            return Simulation.unknown(NOT_NAMED)
        if not all(is_safe_package(impact.ecosystem, name, fixed) for name in binaries):
            return Simulation.unknown(REJECTED)
        safe = [name for name in others if is_safe_package(impact.ecosystem, name, fixed)]
        if not safe:
            return Simulation.unknown(NOT_NAMED)
        target = UpgradeTarget(
            impact.ecosystem, impact.package, fixed, tuple(binaries), tuple(safe)
        )
        found = self._tested(target)
        unsafe = tuple(name for name in others if name not in set(safe))
        return replace(found, left_out=found.left_out + unsafe) if unsafe else found

    def _simulation(self, impact: ServerImpact, fixed: str | None) -> Simulation:
        if fixed is None:
            return Simulation.unknown(f"no fixed version to test (fix: {impact.fix})")
        if not is_safe_package(impact.ecosystem, impact.package, fixed):
            return Simulation.unknown(REJECTED)
        return self._tested(UpgradeTarget(impact.ecosystem, impact.package, fixed))

    def _tested(self, target: UpgradeTarget) -> Simulation:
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
