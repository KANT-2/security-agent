from collections.abc import Sequence
from dataclasses import replace

from agent.assistant.attempt_kind import AttemptKind
from agent.assistant.classification_attempt import ClassificationAttempt
from agent.assistant.classification_decision import ClassificationDecision
from agent.assistant.classification_request import ClassificationRequest
from agent.assistant.classification_round import ClassificationRound
from agent.assistant.classified_event import ClassifiedEvent
from agent.assistant.round_stop import RoundStop
from agent.scan import AdvisoryEvent

# The order to ask in (12/16 decision on #49).
NEW = 0
ONLY_IN_KEV = 1


class Classifier:
    """Classifies the vulnerabilities of one event (#32, AGT-05 step 3).

    An answer an administrator set comes first: that vulnerability is not asked, whatever its
    fingerprint, so the model cannot overwrite it (#65), and it is never counted towards needing
    a person (#66). Code answers every MAL- record, one an administrator set an answer for too
    (AGT-05, 12/16 decision 9 on #49): whether an administrator's answer should count for them
    is not decided. A vulnerability answered before with the same fingerprint is not asked
    again (AGT-05); one that only failed before is, until it needs a person (#66). The rest
    go to one classification round, new ones before those only in KEV: the round asks group 0
    before group 1 even when some new ones failed with errors before, so a round's limit leaves
    KEV ones for later first (12/16 decision on #49). Only public vulnerability data reaches the
    model (SEC-04).

    An administrator's answer whose record's data has changed since it was set is marked, so
    the result message can tell; it is not asked again for that (2026-12-20).

    Without a model, the vulnerabilities on the servers are still classified (2026-12-20): code
    answers "matching is enough" for those the round could not ask, which leaves the findings of
    version matching as the result. Those answers are not kept in the history, so once a model
    is set it is asked about them. One that needs a person still does.
    """

    def __init__(self, round: ClassificationRound) -> None:
        self.round = round

    async def classify(self, event: AdvisoryEvent) -> ClassifiedEvent:
        history = self.round.history
        decided: list[ClassificationDecision] = []
        changed: list[str] = []
        earlier: list[ClassificationAttempt] = []
        to_ask: list[ClassificationRequest] = []
        groups = [(advisory, NEW) for advisory in event.new]
        groups += [(advisory, ONLY_IN_KEV) for advisory in event.kev]
        asked: set[str] = set()
        for advisory, group in groups:
            request = ClassificationRequest.about(advisory, group)
            # Two records can share an id once it is cleaned for storing. Only the first is asked.
            if request.advisory_id in asked:
                continue
            asked.add(request.advisory_id)
            if (decision := history.decision(request.advisory_id)) is not None:
                decided.append(decision)
                kept = decision.data_fingerprint
                if kept is not None and kept != request.data_fingerprint:
                    changed.append(request.advisory_id)
                continue
            attempts = history.attempts(request.advisory_id, request.fingerprint)
            if (answer := _latest_answer(attempts)) is not None:
                earlier.append(answer)
            else:
                to_ask.append(request)
        result = await self.round.run(to_ask)
        without_model: tuple[str, ...] = ()
        if result.stopped is RoundStop.NO_MODEL:
            without_model, result = result.not_asked, replace(result, not_asked=())
        by_code = tuple(advisory.id for advisory in event.malicious)
        return ClassifiedEvent(
            event, by_code, tuple(earlier), result, tuple(decided), tuple(changed), without_model
        )


def _latest_answer(attempts: Sequence[ClassificationAttempt]) -> ClassificationAttempt | None:
    """The last answer since the administrator last asked for the question again, if any."""
    return next(
        (attempt for attempt in reversed(attempts) if attempt.kind is AttemptKind.ANSWER), None
    )
