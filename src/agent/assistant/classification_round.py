from collections.abc import Sequence

from agent.assistant.attempt_history import AttemptHistory
from agent.assistant.attempt_kind import AttemptKind
from agent.assistant.classification_answer import ClassificationAnswer
from agent.assistant.classification_attempt import ClassificationAttempt
from agent.assistant.classification_instructions import CLASSIFICATION_INSTRUCTIONS
from agent.assistant.classification_request import ClassificationRequest
from agent.assistant.classification_round_result import ClassificationRoundResult
from agent.assistant.round_stop import RoundStop
from agent.assistant.task_agent import TaskAgent
from agent.assistant.task_error_cause import TaskErrorCause
from agent.assistant.task_result import TaskResult
from agent.assistant.task_result_kind import TaskResultKind
from agent.assistant.task_spec import TaskSpec
from agent.assistant.unclassified import Unclassified
from agent.models import ModelTask

# Both limits were decided on 12/16 (#90) and can be changed per round.
# Failures in a row with one fingerprint before a person has to look.
FAILURES_BEFORE_PERSON = 3
# Errors in a row in one round before the round stops and leaves the rest for the next one.
ERRORS_BEFORE_STOP = 3

# The classification task: no tools, only the answer (AGT-05, SEC-06). The effort of CLASSIFY is
# low (#41).
CLASSIFY_TASK = TaskSpec(ModelTask.CLASSIFY, CLASSIFICATION_INSTRUCTIONS, ClassificationAnswer)

# Runs that asked nothing: they leave the rest of the round for the next one.
_UNASKED = {TaskResultKind.NO_MODEL: RoundStop.NO_MODEL, TaskResultKind.STOPPED: RoundStop.STOPPED}


class ClassificationRound:
    """Asks the model to classify each new vulnerability once, and handles what goes wrong (#66).

    The model is called through `agent`, the task agent for automatic jobs (#124): it holds the
    model the administrator set, its timeout, retries and effort, the redaction of addresses,
    and keeps each call in model_calls. The round keeps what is classification's: the order,
    the counts, who needs a person, when to stop, and the result.

    A refusal, an error or a reply outside the three answers leaves the vulnerability
    unclassified, with no default answer, and the round moves on to the next one. It never
    switches models or raises the effort to try again (MDL-04). Every attempt is added to the
    history (#65), so the next round knows how often the same question failed.

    Without a model, or with one that cannot be made, the round asks nothing and adds nothing:
    a setting is not the vulnerability's fault (12/18 decision (a) on #124). The scheduled scan
    never runs a round, so it works without a model (OPS-01). The limits must be at least 1.
    `max_asked` caps how many vulnerabilities one round asks; the rest wait for the next round
    (12/16, #49).
    """

    def __init__(
        self,
        agent: TaskAgent,
        history: AttemptHistory,
        *,
        failures_before_person: int = FAILURES_BEFORE_PERSON,
        errors_before_stop: int = ERRORS_BEFORE_STOP,
        max_asked: int | None = None,
    ) -> None:
        limits = (failures_before_person, errors_before_stop)
        if min(limits) < 1 or (max_asked is not None and max_asked < 1):
            raise ValueError("Every limit must be at least 1")
        self.agent = agent
        self.history = history
        self.failures_before_person = failures_before_person
        self.errors_before_stop = errors_before_stop
        self.max_asked = max_asked

    async def run(self, requests: Sequence[ClassificationRequest]) -> ClassificationRoundResult:
        """Ask about each vulnerability once, one run each. Each may appear only once.

        A vulnerability whose question failed too often goes to a person without a call, even
        without a model. The rest are asked group by group, in order within a group, except
        that those whose latest attempts were errors go last in their group, so they cannot use
        up the errors in a row before the others are asked. Only the first `max_asked` of them
        are asked. Without a model the rest are left for the next round.
        """
        ids = [request.advisory_id for request in requests]
        if len(set(ids)) != len(ids):
            raise ValueError("Each vulnerability may be asked only once in a round")

        earlier = {
            request.advisory_id: self.history.attempts(request.advisory_id, request.fingerprint)
            for request in requests
        }
        needs_person: list[Unclassified] = []
        to_ask: list[ClassificationRequest] = []
        for request in requests:
            attempts = earlier[request.advisory_id]
            failures = failures_in_a_row(attempts)
            if failures >= self.failures_before_person:
                needs_person.append(Unclassified(latest_failure(attempts), failures))
            else:
                to_ask.append(request)
        if not self.agent.has_model:
            return ClassificationRoundResult(
                needs_person=tuple(needs_person),
                not_asked=tuple(request.advisory_id for request in to_ask),
                stopped=RoundStop.NO_MODEL,
            )
        # A stable sort: the order is kept among those in one group with as many errors in a row.
        to_ask.sort(
            key=lambda request: (request.group, _errors_in_a_row(earlier[request.advisory_id]))
        )
        cap = len(to_ask) if self.max_asked is None else self.max_asked
        asking, later = to_ask[:cap], to_ask[cap:]

        classified: list[ClassificationAttempt] = []
        unclassified: list[Unclassified] = []
        errors = 0
        for index, request in enumerate(asking):
            result = await self.agent.run(CLASSIFY_TASK, request.data)
            if (unasked := _UNASKED.get(result.kind)) is not None:
                # Nothing was asked, so nothing is added: this one and the rest wait.
                return ClassificationRoundResult(
                    tuple(classified),
                    tuple(unclassified),
                    tuple(needs_person),
                    tuple(rest.advisory_id for rest in [*asking[index:], *later]),
                    unasked,
                    asked=index,
                )
            attempt = _attempt(request, result)
            self.history.add(attempt)
            if attempt.kind is AttemptKind.ANSWER:
                errors = 0
                classified.append(attempt)
                continue
            failures = failures_in_a_row(earlier[request.advisory_id])
            if attempt.is_failure:
                failures += 1
            failed = Unclassified(attempt, failures)
            if attempt.is_failure and failures >= self.failures_before_person:
                needs_person.append(failed)
            else:
                unclassified.append(failed)
            if attempt.kind is not AttemptKind.ERROR:
                errors = 0
                continue
            errors += 1
            left = asking[index + 1 :]
            if errors >= self.errors_before_stop and left:
                return ClassificationRoundResult(
                    tuple(classified),
                    tuple(unclassified),
                    tuple(needs_person),
                    tuple(rest.advisory_id for rest in [*left, *later]),
                    RoundStop.ERRORS_IN_A_ROW,
                    asked=index + 1,
                )
        return ClassificationRoundResult(
            tuple(classified),
            tuple(unclassified),
            tuple(needs_person),
            tuple(rest.advisory_id for rest in later),
            RoundStop.LIMIT if later else None,
            asked=len(asking),
        )


def _attempt(request: ClassificationRequest, result: TaskResult) -> ClassificationAttempt:
    """The attempt the run of the task was: an answer, an invalid reply, a refusal or an error.

    An error keeps only its type, never its message, which may hold an address or a key. Only an
    error the provider gave because of the request counts towards a person (12/16, #90).
    """
    advisory, fingerprint = request.advisory_id, request.fingerprint
    if result.kind is TaskResultKind.ANSWER and isinstance(result.answer, ClassificationAnswer):
        return ClassificationAttempt.answered(advisory, fingerprint, result.answer)
    if result.kind is TaskResultKind.INVALID:
        return ClassificationAttempt.invalid(advisory, fingerprint, result.detail)
    if result.kind is TaskResultKind.REFUSAL:
        return ClassificationAttempt.refused(advisory, fingerprint, result.detail)
    return ClassificationAttempt.failed(
        advisory,
        fingerprint,
        result.detail or "Error",
        caused_by_request=result.cause is TaskErrorCause.REQUEST,
    )


def failures_in_a_row(attempts: Sequence[ClassificationAttempt]) -> int:
    """Failures since the last answer. Errors not caused by the request neither count nor reset.

    The round and the administrators' list both count with it, so they never disagree (#66).
    """
    failures = 0
    for attempt in reversed(attempts):
        if attempt.kind is AttemptKind.ANSWER:
            break
        if attempt.is_failure:
            failures += 1
    return failures


def latest_failure(attempts: Sequence[ClassificationAttempt]) -> ClassificationAttempt:
    """The last attempt that counts as a failure. There must be one."""
    return next(attempt for attempt in reversed(attempts) if attempt.is_failure)


def _errors_in_a_row(attempts: Sequence[ClassificationAttempt]) -> int:
    """Errors of any cause since the last attempt that was not an error."""
    errors = 0
    for attempt in reversed(attempts):
        if attempt.kind is not AttemptKind.ERROR:
            break
        errors += 1
    return errors
