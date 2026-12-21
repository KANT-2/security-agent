from dataclasses import dataclass, field, replace
from typing import Self

from agent.advisories import Advisory
from agent.assistant.classification_attempt import ClassificationAttempt
from agent.assistant.classification_decision import ClassificationDecision
from agent.assistant.classification_round_result import ClassificationRoundResult
from agent.assistant.triage import Triage
from agent.scan import AdvisoryEvent
from agent.storage import storable_text


@dataclass(frozen=True)
class ClassifiedEvent:
    """What classifying one event did with each of its vulnerabilities (#32, #67).

    `by_code` are the MAL- records, which code answers "matching is enough" without a model
    (12/16 decision on #49). `earlier` are answers kept from earlier rounds for the same question,
    so they were not asked again (AGT-05). `result` is this round: the new answers, failures and
    what was left for the next round (#66). `decided` are the answers administrators set for new
    and KEV records, so those were not asked (#65). `data_changed` are the advisory IDs of those
    whose vulnerability data has changed since the administrator set the answer (2026-12-20).
    `without_model` are those no model could be asked about, which code answers "matching is
    enough" for now: no attempt is kept for them, so a model is asked once one is set
    (2026-12-20). The findings and alerts of version matching do not depend on any of it
    (AGT-04).
    """

    event: AdvisoryEvent
    by_code: tuple[str, ...] = ()
    earlier: tuple[ClassificationAttempt, ...] = ()
    result: ClassificationRoundResult = field(default_factory=ClassificationRoundResult)
    decided: tuple[ClassificationDecision, ...] = ()
    data_changed: tuple[str, ...] = ()
    without_model: tuple[str, ...] = ()

    def of_this_round(self) -> Self:
        """Without what code, an administrator or an earlier round answered, for a result told
        every day (2026-12-21)."""
        return replace(self, by_code=(), earlier=(), decided=(), data_changed=(), without_model=())

    def answered(self, triage: Triage) -> tuple[str, ...]:
        """The advisory IDs with this answer: from code for MAL- records, an administrator, an
        earlier round, this one, then code for want of a model, in that order."""
        matching = triage is Triage.MATCHING_IS_ENOUGH
        coded = self.by_code if matching else ()
        for_now = self.without_model if matching else ()
        set_by_admin = [
            decision.advisory_id for decision in self.decided if decision.triage is triage
        ]
        asked = [
            attempt.advisory_id
            for attempt in (*self.earlier, *self.result.classified)
            if attempt.answer is not None and attempt.answer.triage is triage
        ]
        return (*coded, *set_by_admin, *asked, *for_now)

    def for_check_writing(self) -> tuple[Advisory, ...]:
        """The records to write checks for: those answered "check needed" (#67, AGT-05 step 4).

        Only the public records go, new ones first, as they were asked, and an earlier answer
        counts too. So does an administrator's (#64). MAL- records never do: code answers them.
        Neither the model's reason nor the administrator's note goes, so no text a model or a
        person wrote becomes another model's input (SEC-06, #67), and nothing about the servers
        goes either (AGT-05, SEC-04). Whether #33 takes this shape, the reason or only the
        records it has not written yet, is not decided (proposal).
        """
        wanted = {storable_text(advisory_id) for advisory_id in self.answered(Triage.CHECK_NEEDED)}
        chosen: dict[str, Advisory] = {}
        for advisory in self.event.advisories:
            # The history keeps cleaned IDs. Two records sharing one were asked once, as the first.
            advisory_id = storable_text(advisory.id)
            if advisory_id in wanted and advisory_id not in chosen:
                chosen[advisory_id] = advisory
        return tuple(chosen.values())
