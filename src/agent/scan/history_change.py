from dataclasses import dataclass

from agent.results import Status, UnknownReason
from agent.scan.history_change_kind import HistoryChangeKind


@dataclass(frozen=True)
class HistoryChange:
    """A result that a scan found for the first time, or no longer found (#209).

    `gone` says only that it is not there any more: a vulnerability may have been fixed, or its
    package removed, and a check may have been turned off.

    `name` is the vulnerability, the check with its version, or what could not be checked.
    `package` is the package with its version, `status` a check's verdict and `reason` why
    something is unknown.
    """

    kind: HistoryChangeKind
    gone: bool
    name: str
    package: str = ""
    location: str = ""
    status: Status | None = None
    reason: UnknownReason | None = None
