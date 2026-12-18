from agent.remediation.simulation import Simulation
from agent.remediation.upgrade_target import UpgradeTarget
from agent.remediation.upgrade_tester import UpgradeTester

NO_ENVIRONMENT = (
    "no test environment: set VULN_AGENT_UPGRADE_TEST_RUNTIME to docker or podman to simulate"
    " upgrades in containers"
)


class NoUpgradeTester(UpgradeTester):
    """The default: upgrades are only told from their versions, and simulations are unknown."""

    def simulate(self, target: UpgradeTarget) -> Simulation:
        return Simulation.unknown(NO_ENVIRONMENT)
