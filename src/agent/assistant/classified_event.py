from dataclasses import dataclass, field

from agent.assistant.classification_attempt import ClassificationAttempt
from agent.assistant.classification_round_result import ClassificationRoundResult
from agent.assistant.triage import Triage
from agent.scan import AdvisoryEvent


@dataclass(frozen=True)
class ClassifiedEvent:
    """What classifying one event did with each of its vulnerabilities (#32, #67).

    `by_code` are the MAL- records, which code answers "matching is enough" without a model
    (12/16 decision on #49). `earlier` are answers kept from earlier rounds for the same question,
    so they were not asked again (AGT-05). `result` is this round: the new answers, failures and
    what was left for the next round (#66). The findings and alerts of version matching do not
    depend on any of it (AGT-04).
    """

    event: AdvisoryEvent
    by_code: tuple[str, ...] = ()
    earlier: tuple[ClassificationAttempt, ...] = ()
    result: ClassificationRoundResult = field(default_factory=ClassificationRoundResult)

    def answered(self, triage: Triage) -> tuple[str, ...]:
        """The advisory IDs with this answer, from code, an earlier round or this one."""
        coded = self.by_code if triage is Triage.MATCHING_IS_ENOUGH else ()
        asked = [
            attempt.advisory_id
            for attempt in (*self.earlier, *self.result.classified)
            if attempt.answer is not None and attempt.answer.triage is triage
        ]
        return (*coded, *asked)
