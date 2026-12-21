import re
from collections.abc import Iterable

from agent.checks.check_error import CheckError

# The administrator reads each of them before activating the check (SRV-04).
MOST_ADVISORIES = 50
# As sources name their records: CVE-2024-6387, RHSA-2024:4312, GHSA-2x8c-95vh-gfv4. The model
# chooses them and people read them, so nothing to form a sentence with, as in a check's name.
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9:._-]{0,63}", re.ASCII)


def advisory_ids(names: Iterable[str]) -> tuple[str, ...]:
    """The advisory ids of a check, each once and in order (CHK-03).

    Raises CheckError if one is not an id a record can have, or there are too many.
    """
    ids = tuple(sorted(set(names)))
    if len(ids) > MOST_ADVISORIES:
        raise CheckError(f"A check can name at most {MOST_ADVISORIES} vulnerabilities")
    if not all(_ID.fullmatch(each) for each in ids):
        raise CheckError(
            "A vulnerability is named by its id, such as CVE-2024-6387: up to 64 letters a to z,"
            " digits, colons, dots, hyphens and underscores"
        )
    return ids
