import json
import logging
from collections.abc import Sequence
from datetime import UTC, datetime
from time import monotonic
from typing import Any

from langchain_core.exceptions import (
    ContextOverflowError,
    ModelInvalidRequestError,
    ModelRefusalError,
    OutputParserException,
)
from langchain_core.language_models import LanguageModelInput
from langchain_core.messages import AIMessage, BaseMessage
from langchain_core.output_parsers.openai_tools import PydanticToolsParser
from langchain_core.runnables import Runnable
from pydantic import ValidationError

from agent.assistant.attempt_history import AttemptHistory
from agent.assistant.attempt_kind import AttemptKind
from agent.assistant.classification_answer import ClassificationAnswer
from agent.assistant.classification_attempt import ClassificationAttempt
from agent.assistant.classification_request import ClassificationRequest
from agent.assistant.classification_round_result import ClassificationRoundResult
from agent.assistant.model_call_log import ModelCallLog
from agent.assistant.model_call_outcome import ModelCallOutcome
from agent.assistant.model_call_record import ModelCallRecord
from agent.assistant.refusal import refusal_reason
from agent.assistant.round_stop import RoundStop
from agent.assistant.unclassified import Unclassified
from agent.models import ModelTask, ReasoningEffort, create_model, effort_settings

logger = logging.getLogger(__name__)

# Both limits were decided on 12/16 (#90) and can be changed per round.
# Failures in a row with one fingerprint before a person has to look.
FAILURES_BEFORE_PERSON = 3
# Errors in a row in one round before the round stops and leaves the rest for the next one.
ERRORS_BEFORE_STOP = 3

# Errors a provider gives because of the request itself: an invalid request (HTTP 400) or an
# input over the model's context. They count as failures of the vulnerability (12/16, #90).
# LangChain's Anthropic, OpenAI and Google integrations raise these classes.
REQUEST_ERRORS = (ModelInvalidRequestError, ContextOverflowError)

# Google gives HTTP 400 for some problems of the account as well, such as a wrong or expired
# API key (ErrorInfo reason API_KEY_INVALID) or the free tier in a region without it (status
# FAILED_PRECONDITION). These are not the request's fault. The googleapis.com domain of
# ErrorInfo belongs to Google's service infrastructure: its reasons
# (google/api/error_reason.proto) are all about the key, the project, billing, quota or policy.
_ACCOUNT_STATUSES = frozenset({"FAILED_PRECONDITION"})
_ACCOUNT_DOMAIN = "googleapis.com"

# Providers whose max_retries counts every attempt, the first one included. langchain-google-genai
# passes it to the Google SDK as the number of attempts, and 0 there means the SDK's default of
# five more. The round's max_retries counts the calls after the first, as Anthropic and OpenAI do.
_RETRIES_COUNT_THE_FIRST = frozenset({"google_genai"})

# How each attempt is kept in model_calls (#87). The provider did answer an invalid reply, so it
# is an answer there and the classification history says it was invalid. This follows
# pang789789's opinion (12/16) and waits for kyeju's decision (#90, item 8).
_OUTCOMES = {
    AttemptKind.ANSWER: ModelCallOutcome.ANSWER,
    AttemptKind.INVALID: ModelCallOutcome.ANSWER,
    AttemptKind.REFUSAL: ModelCallOutcome.REFUSAL,
    AttemptKind.ERROR: ModelCallOutcome.ERROR,
}

_PARSER = PydanticToolsParser(tools=[ClassificationAnswer], first_tool_only=True)


class ClassificationRound:
    """Asks the model to classify each new vulnerability once, and handles what goes wrong (#66).

    A refusal, an error or a reply outside the three answers leaves the vulnerability
    unclassified, with no default answer, and the round moves on to the next one. It never
    switches models or raises the effort to try again (MDL-04). Every attempt is added to the
    history (#65), so the next round knows how often the same question failed.

    `spec` is the model for automatic jobs, as '<provider>:<model ID>'. Without one the round
    asks nothing. The scheduled scan never runs a round, so it works without a model (OPS-01).
    The limits must be at least 1. `max_asked` caps how many vulnerabilities one round asks;
    the rest wait for the next round (12/16, #49). `timeout` (seconds) and `max_retries` go to
    the provider, which otherwise waits up to 10 minutes; unset, the provider's own defaults
    apply. With `calls`, each call is kept in model_calls (#87) without its body. Keeping it is
    only a record of usage: if it fails, the round goes on and logs the error's type. Saving the
    history is not: without it the next round cannot count failures, so its error ends the round.
    """

    def __init__(
        self,
        spec: str | None,
        history: AttemptHistory,
        *,
        failures_before_person: int = FAILURES_BEFORE_PERSON,
        errors_before_stop: int = ERRORS_BEFORE_STOP,
        max_asked: int | None = None,
        timeout: float | None = None,
        max_retries: int | None = None,
        calls: ModelCallLog | None = None,
    ) -> None:
        limits = (failures_before_person, errors_before_stop)
        if min(limits) < 1 or (max_asked is not None and max_asked < 1):
            raise ValueError("Every limit must be at least 1")
        if timeout is not None and timeout <= 0:
            raise ValueError("The timeout must be more than 0 seconds")
        if max_retries is not None and max_retries < 0:
            raise ValueError("The retries cannot be fewer than 0")
        self.spec = spec
        self.history = history
        self.failures_before_person = failures_before_person
        self.errors_before_stop = errors_before_stop
        self.max_asked = max_asked
        self.timeout = timeout
        self.max_retries = max_retries
        self.calls = calls

    async def run(self, requests: Sequence[ClassificationRequest]) -> ClassificationRoundResult:
        """Ask about each vulnerability once, one call each. Each may appear only once.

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
        runnable, effort = model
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
            failures = _failures_in_a_row(earlier[request.advisory_id])
            attempt, call = await self._ask(runnable, effort, request)
            # The history first: the next round needs it to count failures.
            self.history.add(attempt)
            self._keep(call)
            if attempt.kind is AttemptKind.ANSWER:
                errors = 0
                classified.append(attempt)
                continue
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
                )
        return ClassificationRoundResult(
            tuple(classified),
            tuple(unclassified),
            tuple(needs_person),
            tuple(rest.advisory_id for rest in later),
            RoundStop.LIMIT if later else None,
        )

    def _keep(self, call: ModelCallRecord) -> None:
        """Keep the call in model_calls, if there is a log, without ending the round on failure.

        Usage is only a record. Keeping it fails, for example, on a negative token count from
        the provider or a database error on that insert alone. A month without a partition stops
        the history first, as every monthly log has the same months. Only the error's type is
        logged, as its message can hold connection details.
        """
        if self.calls is None:
            return
        try:
            self.calls.add(call)
        except Exception as error:  # noqa: BLE001 - a usage record must not end the round.
            logger.warning(
                "Could not keep a classification call in model_calls (%s)", type(error).__name__
            )

    def _model(
        self,
    ) -> tuple[Runnable[LanguageModelInput, AIMessage], ReasoningEffort | None] | None:
        """The model, asked to answer with ClassificationAnswer at the classification effort,
        and the effort it is sent, if any.

        The effort is bound in the same call as the tool: create_task_model binds it first, and
        binding the tool after that drops it. The tool is offered, not forced, because Claude
        Opus 5.5, Sonnet 5.5 and Fable 5.1 and later reject forced tool use. So the instructions
        (#64) must ask for the tool by name. A reply without exactly one call of it is invalid.
        """
        if not self.spec:
            return None
        settings: dict[str, Any] = {}
        if self.timeout is not None:
            settings["timeout"] = self.timeout
        if self.max_retries is not None:
            first = self.spec.partition(":")[0] in _RETRIES_COUNT_THE_FIRST
            settings["max_retries"] = self.max_retries + 1 if first else self.max_retries
        try:
            model = create_model(self.spec, **settings)
        except ValueError:
            # An unknown provider, no model ID or a missing key: there is no model to ask.
            return None
        effort = effort_settings(self.spec, model, ModelTask.CLASSIFY)
        runnable = model.bind_tools([ClassificationAnswer], tool_choice="auto", **effort)
        return runnable, ModelTask.CLASSIFY.effort if effort else None

    async def _ask(
        self,
        model: Runnable[LanguageModelInput, AIMessage],
        effort: ReasoningEffort | None,
        request: ClassificationRequest,
    ) -> tuple[ClassificationAttempt, ModelCallRecord]:
        """The attempt, and the call to keep in model_calls."""
        at, started = datetime.now(UTC), monotonic()
        reply: AIMessage | None = None
        try:
            reply = await model.ainvoke(list(request.messages))
            attempt = _attempt(request, reply)
        except Exception as error:  # noqa: BLE001 - one vulnerability must not end the round.
            attempt = _failed(request, error)
        return attempt, self._call(at, started, effort, reply, attempt)

    def _call(
        self,
        at: datetime,
        started: float,
        effort: ReasoningEffort | None,
        reply: AIMessage | None,
        attempt: ClassificationAttempt,
    ) -> ModelCallRecord:
        """The call without its body: which model answered, how, and its tokens (#87)."""
        provider, _, model = (self.spec or "").partition(":")
        usage = (reply.usage_metadata if reply is not None else None) or {}
        return ModelCallRecord(
            at=at,
            task=ModelTask.CLASSIFY,
            provider=provider,
            model=model,
            input_tokens=usage.get("input_tokens", 0),
            output_tokens=usage.get("output_tokens", 0),
            duration_ms=round((monotonic() - started) * 1000),
            outcome=_OUTCOMES[attempt.kind],
            effort=effort,
        )


def _attempt(request: ClassificationRequest, reply: AIMessage) -> ClassificationAttempt:
    """What the reply is: a refusal, one of the three answers, or invalid."""
    advisory, fingerprint = request.advisory_id, request.fingerprint
    # The same check as the chat's (#89). It reads each provider's refusal through LangChain.
    reason = refusal_reason(reply)
    if reason is not None:
        return ClassificationAttempt.refused(advisory, fingerprint, reason)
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


def _failed(request: ClassificationRequest, error: Exception) -> ClassificationAttempt:
    """What an exception during the call is: an error, or an invalid reply that LangChain could
    not read.
    """
    advisory, fingerprint = request.advisory_id, request.fingerprint
    arguments = _arguments_not_an_object(error)
    if arguments is not None:
        return ClassificationAttempt.invalid(advisory, fingerprint, arguments)
    # Only the type: the message may hold an address or a key. The refusal check failing is an
    # error too.
    return ClassificationAttempt.failed(
        advisory, fingerprint, type(error).__name__, caused_by_request=_caused_by_request(error)
    )


def _arguments_not_an_object(error: Exception) -> str | None:
    """The tool call arguments, as JSON, when the model sent valid JSON that is not an object.

    LangChain's OpenAI integration builds the reply inside the call, and AIMessage refuses such
    arguments there. So the reply never comes back, only this error. It is the model's answer
    outside the three, not a fault of the provider. Its tokens are not known.
    """
    if not isinstance(error, ValidationError):
        return None
    problems = error.errors()
    if not problems or not all(
        problem["loc"][:1] == ("tool_calls",) and problem["loc"][-1:] == ("args",)
        for problem in problems
    ):
        return None
    calls = [{"args": problem["input"]} for problem in problems]
    return json.dumps(calls, ensure_ascii=False, default=str)


def _caused_by_request(error: Exception) -> bool:
    """Whether the provider refused the request itself, not the account behind it."""
    if not isinstance(error, REQUEST_ERRORS):
        return False
    return not any(_about_the_account(e) for e in (error, error.__cause__) if e is not None)


def _about_the_account(error: BaseException) -> bool:
    """Whether a Google error (google.genai's APIError) is about the account, not the request.

    LangChain's Google integration keeps Google's error as the cause of its own.
    """
    if getattr(error, "status", None) in _ACCOUNT_STATUSES:
        return True
    body = getattr(error, "details", None)
    if isinstance(body, dict) and isinstance(body.get("error"), dict):
        body = body["error"]
    details = body.get("details") if isinstance(body, dict) else None
    return isinstance(details, list) and any(
        isinstance(detail, dict)
        and str(detail.get("@type", "")).endswith("google.rpc.ErrorInfo")
        and detail.get("domain") == _ACCOUNT_DOMAIN
        for detail in details
    )


def _one_call(reply: BaseMessage) -> bool:
    """Whether the reply holds exactly one tool call and no broken one. Two answers are none."""
    return len(getattr(reply, "tool_calls", [])) == 1 and not getattr(
        reply, "invalid_tool_calls", []
    )


def _returned(reply: BaseMessage) -> str:
    """What the model returned: its text, then its tool calls as JSON. No thinking."""
    calls = [
        {"name": call["name"], "args": call["args"]}
        for call in [*getattr(reply, "tool_calls", []), *getattr(reply, "invalid_tool_calls", [])]
    ]
    parts = [reply.text] if reply.text else []
    if calls:
        parts.append(json.dumps(calls, ensure_ascii=False, default=str))
    return "\n".join(parts)


def _failures_in_a_row(attempts: Sequence[ClassificationAttempt]) -> int:
    """Failures since the last answer. Errors not caused by the request neither count nor
    reset.
    """
    failures = 0
    for attempt in reversed(attempts):
        if attempt.kind is AttemptKind.ANSWER:
            break
        if attempt.is_failure:
            failures += 1
    return failures


def _errors_in_a_row(attempts: Sequence[ClassificationAttempt]) -> int:
    """Errors of any cause since the last attempt that was not an error."""
    errors = 0
    for attempt in reversed(attempts):
        if attempt.kind is not AttemptKind.ERROR:
            break
        errors += 1
    return errors


def _latest_failure(attempts: Sequence[ClassificationAttempt]) -> ClassificationAttempt:
    return next(attempt for attempt in reversed(attempts) if attempt.is_failure)
