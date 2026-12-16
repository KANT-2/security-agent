import json
from collections.abc import Sequence

from langchain_core.exceptions import ModelRefusalError, OutputParserException
from langchain_core.language_models import LanguageModelInput
from langchain_core.messages import AIMessage, BaseMessage
from langchain_core.output_parsers.openai_tools import PydanticToolsParser
from langchain_core.runnables import Runnable
from pydantic import ValidationError

from agent.assistant import model_failure_middleware
from agent.assistant.attempt_history import AttemptHistory
from agent.assistant.attempt_kind import AttemptKind
from agent.assistant.classification_answer import ClassificationAnswer
from agent.assistant.classification_attempt import ClassificationAttempt
from agent.assistant.classification_request import ClassificationRequest
from agent.assistant.classification_round_result import ClassificationRoundResult
from agent.assistant.failure_kind import FailureKind
from agent.assistant.model_failure_error import ModelFailureError
from agent.assistant.round_stop import RoundStop
from agent.assistant.unclassified import Unclassified
from agent.models import ModelTask, create_model, effort_settings

# Both limits are proposals under review (#66).
# Invalid replies or refusals in a row with one fingerprint before a person has to look.
FAILURES_BEFORE_PERSON = 3
# Errors in a row in one round before the round stops and leaves the rest for the next one.
ERRORS_BEFORE_STOP = 3

_PARSER = PydanticToolsParser(tools=[ClassificationAnswer], first_tool_only=True)


class ClassificationRound:
    """Asks the model to classify each new vulnerability once, and handles what goes wrong (#66).

    A refusal, an error or a reply outside the three answers leaves the vulnerability
    unclassified, with no default answer, and the round moves on to the next one. It never
    switches models or raises the effort to try again (MDL-04). Every attempt is added to the
    history (#65), so the next round knows how often the same question failed.

    `spec` is the model for automatic jobs, as '<provider>:<model ID>'. Without one the round
    asks nothing. The scheduled scan never runs a round, so it works without a model (OPS-01).
    Both limits must be at least 1.
    """

    def __init__(
        self,
        spec: str | None,
        history: AttemptHistory,
        *,
        failures_before_person: int = FAILURES_BEFORE_PERSON,
        errors_before_stop: int = ERRORS_BEFORE_STOP,
    ) -> None:
        if failures_before_person < 1 or errors_before_stop < 1:
            raise ValueError("Both limits must be at least 1")
        self.spec = spec
        self.history = history
        self.failures_before_person = failures_before_person
        self.errors_before_stop = errors_before_stop

    async def run(self, requests: Sequence[ClassificationRequest]) -> ClassificationRoundResult:
        """Ask about each vulnerability once, one call each. Each may appear only once.

        A vulnerability whose question failed too often goes to a person without a call, even
        without a model. The rest are asked in order, except that those whose latest attempts
        were errors go last, so they cannot use up the errors in a row before the others are
        asked. Without a model the rest are left for the next round.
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
            failures = _failures_in_a_row(attempts)
            if failures >= self.failures_before_person:
                needs_person.append(Unclassified(_latest_failure(attempts), failures))
            else:
                to_ask.append(request)
        model = self._model()
        if model is None:
            return ClassificationRoundResult(
                needs_person=tuple(needs_person),
                not_asked=tuple(request.advisory_id for request in to_ask),
                stopped=RoundStop.NO_MODEL,
            )
        # A stable sort: the order is kept among those with as many errors in a row.
        to_ask.sort(key=lambda request: _errors_in_a_row(earlier[request.advisory_id]))

        classified: list[ClassificationAttempt] = []
        unclassified: list[Unclassified] = []
        errors = 0
        for index, request in enumerate(to_ask):
            failures = _failures_in_a_row(earlier[request.advisory_id])
            attempt = await _ask(model, request)
            self.history.add(attempt)
            if attempt.kind is AttemptKind.ERROR:
                errors += 1
                unclassified.append(Unclassified(attempt, failures))
                left = to_ask[index + 1 :]
                if errors >= self.errors_before_stop and left:
                    return ClassificationRoundResult(
                        tuple(classified),
                        tuple(unclassified),
                        tuple(needs_person),
                        tuple(rest.advisory_id for rest in left),
                        RoundStop.ERRORS_IN_A_ROW,
                    )
                continue

            errors = 0
            if attempt.kind is AttemptKind.ANSWER:
                classified.append(attempt)
                continue
            failures += 1
            failed = Unclassified(attempt, failures)
            if failures >= self.failures_before_person:
                needs_person.append(failed)
            else:
                unclassified.append(failed)
        return ClassificationRoundResult(
            tuple(classified), tuple(unclassified), tuple(needs_person)
        )

    def _model(self) -> Runnable[LanguageModelInput, AIMessage] | None:
        """The model, asked to answer with ClassificationAnswer at the classification effort.

        The effort is bound in the same call as the tool: create_task_model binds it first, and
        binding the tool after that drops it. The tool is offered, not forced, because Claude
        Opus 5.5, Sonnet 5.5 and Fable 5.1 and later reject forced tool use. So the instructions
        (#64) must ask for the tool by name. A reply without exactly one call of it is invalid.
        """
        if not self.spec:
            return None
        try:
            model = create_model(self.spec)
        except ValueError:
            # An unknown provider or a missing key: there is no model to ask.
            return None
        settings = effort_settings(self.spec, model, ModelTask.CLASSIFY)
        return model.bind_tools([ClassificationAnswer], tool_choice="auto", **settings)


async def _ask(
    model: Runnable[LanguageModelInput, AIMessage], request: ClassificationRequest
) -> ClassificationAttempt:
    advisory, fingerprint = request.advisory_id, request.fingerprint
    try:
        reply = await model_failure_middleware.checked(model.ainvoke(list(request.messages)))
    except ModelFailureError as failure:
        if failure.kind is FailureKind.REFUSAL:
            return ClassificationAttempt.refused(advisory, fingerprint, failure.reason)
        # The reason holds the error message, which may hold an address or a key.
        error = type(failure.__cause__ or failure).__name__
        return ClassificationAttempt.failed(advisory, fingerprint, error)
    except Exception as error:  # noqa: BLE001 - one vulnerability must not end the round.
        # Such as the refusal check itself failing.
        return ClassificationAttempt.failed(advisory, fingerprint, type(error).__name__)
    try:
        answer = _PARSER.invoke(reply)
    except ModelRefusalError as refusal:
        # refusal_reason finds refusals first. One it misses must not end the round.
        return ClassificationAttempt.refused(advisory, fingerprint, str(refusal))
    except (OutputParserException, ValidationError):
        answer = None
    if not isinstance(answer, ClassificationAnswer) or not _one_call(reply):
        return ClassificationAttempt.invalid(advisory, fingerprint, _returned(reply))
    return ClassificationAttempt.answered(advisory, fingerprint, answer)


def _one_call(reply: BaseMessage) -> bool:
    """Whether the reply holds exactly one tool call and no broken one. Two answers are none."""
    return len(getattr(reply, "tool_calls", [])) == 1 and not getattr(
        reply, "invalid_tool_calls", []
    )


def _returned(reply: BaseMessage) -> str:
    """What the model returned: its text, then its tool calls as JSON."""
    calls = [
        {"name": call["name"], "args": call["args"]}
        for call in [*getattr(reply, "tool_calls", []), *getattr(reply, "invalid_tool_calls", [])]
    ]
    parts = [reply.text] if reply.text else []
    if calls:
        parts.append(json.dumps(calls, ensure_ascii=False, default=str))
    return "\n".join(parts)


def _failures_in_a_row(attempts: Sequence[ClassificationAttempt]) -> int:
    """Invalid replies and refusals since the last answer. Errors neither count nor reset."""
    failures = 0
    for attempt in reversed(attempts):
        if attempt.kind is AttemptKind.ANSWER:
            break
        if attempt.kind in (AttemptKind.INVALID, AttemptKind.REFUSAL):
            failures += 1
    return failures


def _errors_in_a_row(attempts: Sequence[ClassificationAttempt]) -> int:
    """Errors since the last attempt that was not an error."""
    errors = 0
    for attempt in reversed(attempts):
        if attempt.kind is not AttemptKind.ERROR:
            break
        errors += 1
    return errors


def _latest_failure(attempts: Sequence[ClassificationAttempt]) -> ClassificationAttempt:
    return next(
        attempt
        for attempt in reversed(attempts)
        if attempt.kind in (AttemptKind.INVALID, AttemptKind.REFUSAL)
    )
