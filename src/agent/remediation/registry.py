"""The upgrade testers (#60), by the container runtime chosen in VULN_AGENT_UPGRADE_TEST_RUNTIME."""

from agent.remediation.container_runtime import ContainerRuntime
from agent.remediation.container_upgrade_tester import ContainerUpgradeTester
from agent.remediation.no_upgrade_tester import NoUpgradeTester
from agent.remediation.upgrade_tester import UpgradeTester

RUNTIMES = ("docker", "podman")


def upgrade_tester(runtime: str | None) -> UpgradeTester:
    """The tester for a runtime, or the one that only tells versions apart without a runtime."""
    if runtime is None:
        return NoUpgradeTester()
    if runtime not in RUNTIMES:
        raise ValueError(f"Unknown container runtime {runtime!r}. Available: {', '.join(RUNTIMES)}")
    return ContainerUpgradeTester(ContainerRuntime(runtime))
