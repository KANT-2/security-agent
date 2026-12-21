from dataclasses import dataclass
from datetime import datetime

from agent.results import CheckResult, UnknownReason


@dataclass(frozen=True)
class CheckTrial:
    """What a version made of the latest snapshot of a server, for administrators (SRV-04).

    An administrator has to run one before a version the model wrote is activated. `by_code` marks
    one that code ran for a check written automatically (AGT-05), which does not count as an
    administrator having seen it (2026-12-21). Only administrators see them: a
    model that saw verdicts of its drafts could spell out a snapshot's values (AGT-04).

    `applies` tells whether the check would run on the server once active: not if it is about
    vulnerabilities that matching finds none of there (CHK-03). It was run all the same, to show
    what it makes of a real server. `collected_at` is the snapshot's time, or None if the server
    was never collected. `tried_at` is None until CheckStore.save_trial keeps it.
    """

    result: CheckResult
    applies: bool = True
    collected_at: datetime | None = None
    tried_at: datetime | None = None
    by_code: bool = False

    @property
    def ran(self) -> bool:
        """Whether the check judged a snapshot. An unknown verdict for facts that could not be read
        is one, but a server never collected or a check that failed shows nothing of it."""
        unknown = self.result.unknown
        failed = unknown is not None and unknown.reason is UnknownReason.CHECK_FAILED
        return self.collected_at is not None and not failed
