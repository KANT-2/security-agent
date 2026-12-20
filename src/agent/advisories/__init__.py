"""Public vulnerability data from OSV, matched locally (VUL-01).

Never send server names, addresses or package lists to OSV, or to the KEV list's host.
"""

from agent.advisories.advisory import Advisory
from agent.advisories.advisory_error import AdvisoryError
from agent.advisories.advisory_matcher import AdvisoryMatcher
from agent.advisories.advisory_store import AdvisoryStore
from agent.advisories.advisory_updater import AdvisoryUpdater
from agent.advisories.affected_range import AffectedRange
from agent.advisories.kev_client import KevClient
from agent.advisories.kev_store import KevStore
from agent.advisories.osv_client import OsvClient

__all__ = [
    "Advisory",
    "AdvisoryError",
    "AdvisoryMatcher",
    "AdvisoryStore",
    "AdvisoryUpdater",
    "AffectedRange",
    "KevClient",
    "KevStore",
    "OsvClient",
]
