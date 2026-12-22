from dataclasses import dataclass

from agent.remediation.change_kind import ChangeKind
from agent.remediation.simulation import Simulation


@dataclass(frozen=True)
class UpgradeTest:
    """What upgrading one package of one server to its fixed version would do (#60).

    `change` is told from the versions alone and is always there. `simulation` is the simulated
    upgrade in a test environment, or unknown with its reason when there is none (CHK-04).
    `together` is the same with the names of the server's other packages, or None for what is no
    package of its distribution, has no fix, or is a kernel, which is installed beside the old one.
    """

    server: str
    ecosystem: str
    package: str
    installed_version: str
    fixed_version: str | None
    change: ChangeKind
    simulation: Simulation
    together: Simulation | None = None
