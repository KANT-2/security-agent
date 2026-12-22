from enum import StrEnum


class WorkCommandState(StrEnum):
    """Where a proposed command stands (REM-01)."""

    WAITING = "waiting"
    # Too old to approve, or its server or work account was registered again or removed.
    EXPIRED = "expired"
    DENIED = "denied"
    RUNNING = "running"
    FINISHED = "finished"
    # It started and its end was not seen. It may have finished, failed or still run.
    UNKNOWN = "unknown"
