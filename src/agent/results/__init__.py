"""What a scan reports.

Anything that could not be checked is UNKNOWN, never OK (CHK-04).
"""

from agent.results.check_result import CheckResult
from agent.results.exposure import Exposure, exposure_rank
from agent.results.exposure_kind import ExposureKind
from agent.results.finding import Finding
from agent.results.finding_counts import (
    FINDING_UNIT,
    cut_lines,
    exposure_totals,
    finding_rank,
    finding_totals,
    fixable_groups,
    severity_totals,
)
from agent.results.fix_status import FixStatus
from agent.results.formatting import format_report
from agent.results.plain_text import is_plain, one_line
from agent.results.server_report import ServerReport
from agent.results.severity import Severity, highest_severity, severity_rank
from agent.results.status import Status
from agent.results.suppressed_result import SuppressedResult
from agent.results.unknown import Unknown
from agent.results.unknown_error import UnknownError
from agent.results.unknown_reason import UnknownReason

__all__ = [
    "FINDING_UNIT",
    "CheckResult",
    "Exposure",
    "ExposureKind",
    "Finding",
    "FixStatus",
    "ServerReport",
    "Severity",
    "Status",
    "SuppressedResult",
    "Unknown",
    "UnknownError",
    "UnknownReason",
    "cut_lines",
    "exposure_rank",
    "exposure_totals",
    "finding_rank",
    "finding_totals",
    "fixable_groups",
    "format_report",
    "highest_severity",
    "is_plain",
    "one_line",
    "severity_rank",
    "severity_totals",
]
