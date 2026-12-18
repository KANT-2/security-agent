from abc import ABC, abstractmethod

from agent.remediation.simulation import Simulation
from agent.remediation.upgrade_target import UpgradeTarget


class UpgradeTester(ABC):
    """Simulates upgrades away from the servers (#60). Nothing runs on a server (SEC-01).

    The target's package and version have been checked with is_safe_package before this is
    called. Register a tester in registry.py.
    """

    @abstractmethod
    def simulate(self, target: UpgradeTarget) -> Simulation: ...
