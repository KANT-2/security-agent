from dataclasses import dataclass, field

from agent.assistant.check_writing_attempt import CheckWritingAttempt
from agent.assistant.round_stop import RoundStop


@dataclass(frozen=True)
class CheckWritingResult:
    """What one round of writing checks did with each vulnerability (AGT-05 step 4).

    `attempts` are this round's runs. `needs_person` are the ids of those of them that have now
    failed too often. `earlier` are the latest runs of those not asked again: they wait for a
    fact, cannot be told, or need a person. `not_asked` are the ids left for the next round, and
    `stopped` says why. Those a check is already about are left out.
    """

    attempts: tuple[CheckWritingAttempt, ...] = ()
    needs_person: frozenset[str] = field(default_factory=frozenset)
    earlier: tuple[CheckWritingAttempt, ...] = ()
    not_asked: tuple[str, ...] = ()
    stopped: RoundStop | None = None
