from enum import StrEnum


class ServerScanState(StrEnum):
    """How far a scan an administrator started is (#209).

    LOST has no end recorded and does not run in this web process: whether it ended is not known.
    """

    RUNNING = "running"
    FINISHED = "finished"
    FAILED = "failed"
    LOST = "lost"
