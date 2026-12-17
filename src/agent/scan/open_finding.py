from dataclasses import dataclass
from datetime import datetime

from agent.results import Finding


@dataclass(frozen=True)
class OpenFinding:
    """A finding not resolved yet, with when the snapshot it was last found in was collected (#59).

    `collected_at` tells how old its version is: a later snapshot that could not read the package
    leaves it open with the version it had. None if the scan had no snapshot time.
    """

    finding: Finding
    collected_at: datetime | None
