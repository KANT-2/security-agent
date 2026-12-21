import re
from datetime import UTC, datetime

# Seconds up to the year 5138. A longer number is no time a server's clock tells, and datetime
# cannot hold one much longer.
_SECONDS = re.compile(r"[0-9]{1,11}")


def epoch_time(seconds: str) -> datetime:
    """The time a server printed as whole seconds since the epoch. Raises ValueError otherwise.

    int() alone would also take signs, spaces and digits of other scripts, and a number too large
    for a time raises OverflowError, which would end the scan (SEC-06).
    """
    if not _SECONDS.fullmatch(seconds):
        raise ValueError("Not seconds since the epoch")
    return datetime.fromtimestamp(int(seconds), UTC)
