"""Public vulnerability data from OSV, and from NVD for what OSV does not cover, matched locally
(VUL-01, #108).

Never send server names, addresses or package lists to OSV, NVD, or the KEV list's host.
"""

from agent.advisories.advisory import Advisory
from agent.advisories.advisory_error import AdvisoryError
from agent.advisories.advisory_matcher import AdvisoryMatcher
from agent.advisories.advisory_store import AdvisoryStore
from agent.advisories.advisory_updater import AdvisoryUpdater
from agent.advisories.affected_range import AffectedRange
from agent.advisories.cpe import Cpe
from agent.advisories.kernel_cve_client import KernelCveClient
from agent.advisories.kernel_cve_store import KernelCveStore
from agent.advisories.kernel_cve_updater import KernelCveUpdater
from agent.advisories.kernel_modules import modules_of
from agent.advisories.kev_client import KevClient
from agent.advisories.kev_store import KevStore
from agent.advisories.nvd_advisory import nvd_advisory
from agent.advisories.nvd_client import NvdClient
from agent.advisories.nvd_configuration import NvdConfiguration
from agent.advisories.nvd_cpe_match import NvdCpeMatch
from agent.advisories.nvd_match import NvdMatch
from agent.advisories.nvd_matcher import NVD, NvdMatcher
from agent.advisories.nvd_node import NvdNode
from agent.advisories.nvd_product import NvdProduct
from agent.advisories.nvd_products import PRODUCTS, nvd_product
from agent.advisories.nvd_record import NvdRecord
from agent.advisories.nvd_store import NvdStore
from agent.advisories.nvd_updater import NvdUpdater
from agent.advisories.osv_client import OsvClient
from agent.advisories.vulnerability_text import VulnerabilityText
from agent.advisories.vulnerability_texts import VulnerabilityTexts

__all__ = [
    "NVD",
    "PRODUCTS",
    "Advisory",
    "AdvisoryError",
    "AdvisoryMatcher",
    "AdvisoryStore",
    "AdvisoryUpdater",
    "AffectedRange",
    "Cpe",
    "KernelCveClient",
    "KernelCveStore",
    "KernelCveUpdater",
    "KevClient",
    "KevStore",
    "NvdClient",
    "NvdConfiguration",
    "NvdCpeMatch",
    "NvdMatch",
    "NvdMatcher",
    "NvdNode",
    "NvdProduct",
    "NvdRecord",
    "NvdStore",
    "NvdUpdater",
    "OsvClient",
    "VulnerabilityText",
    "VulnerabilityTexts",
    "modules_of",
    "nvd_advisory",
    "nvd_product",
]
