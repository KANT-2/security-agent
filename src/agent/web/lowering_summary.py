from agent.results import Severity
from agent.web.suppression_summary import SuppressionSummary


class LoweringSummary(SuppressionSummary):
    """One lowered severity in force: from what to what, where, why, until when and by whom."""

    severity: Severity
    lowered_from: Severity
