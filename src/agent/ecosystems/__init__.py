"""Package ecosystems: their names in OSV and their version rules.

Other code depends only on Ecosystem. To add one, add it to ECOSYSTEMS in registry.py.
"""

from agent.ecosystems.distro_ecosystem import DistroEcosystem
from agent.ecosystems.ecosystem import Ecosystem
from agent.ecosystems.language_ecosystem import LanguageEcosystem
from agent.ecosystems.registry import ECOSYSTEMS, distro_ecosystem, get_ecosystem

__all__ = [
    "ECOSYSTEMS",
    "DistroEcosystem",
    "Ecosystem",
    "LanguageEcosystem",
    "distro_ecosystem",
    "get_ecosystem",
]
