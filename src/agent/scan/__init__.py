"""Scanning servers and reporting what is new. Verdicts never come from an LLM (AGT-03).

Verdicts are reached from snapshots (CHK-06): the Scanner has them collected, then the Evaluator
judges them without connecting.
"""

from agent.scan.alert import build_alert
from agent.scan.evaluator import Evaluator
from agent.scan.event import Event
from agent.scan.event_kind import EventKind
from agent.scan.report_store import ReportStore
from agent.scan.scanner import Scanner
from agent.scan.scheduled_scan import ScheduledScan

__all__ = [
    "Evaluator",
    "Event",
    "EventKind",
    "ReportStore",
    "Scanner",
    "ScheduledScan",
    "build_alert",
]
