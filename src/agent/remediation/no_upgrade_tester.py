from agent.remediation.simulation import Simulation
from agent.remediation.upgrade_target import UpgradeTarget
from agent.remediation.upgrade_tester import UpgradeTester

NO_ENVIRONMENT = (
    "no test environment: set VULN_AGENT_UPGRADE_TEST_RUNTIME to docker or podman to simulate"
    " upgrades in containers"
)


class NoUpgradeTester(UpgradeTester):
    """The default: upgrades are only told from their versions, and simulations are unknown.

    `reason` says why there is no test environment, such as a setting that cannot be used.
    """

    def __init__(self, reason: str = NO_ENVIRONMENT) -> None:
        self.reason = reason

    def simulate(self, target: UpgradeTarget) -> Simulation:
        return Simulation.unknown(self.reason)
