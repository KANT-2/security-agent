from enum import StrEnum


class LookAction(StrEnum):
    """What a scheduled scan did with a server (#209)."""

    # Nothing showed a change, so the snapshot from before was judged again.
    KEPT = "kept"
    COLLECTED = "collected"
    # The server was not asked: only the vulnerability data was new (OPS-01).
    JUDGED = "judged"
