"""#66: a refusal, an error, an answer outside the three, or no model at all."""

import asyncio
import json
import logging
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from unittest.mock import create_autospec

import pytest
from google.genai.errors import ClientError
from langchain_anthropic.chat_models import (
    AnthropicContextOverflowError,
    AnthropicInvalidRequestError,
    AnthropicTimeoutError,
)
from langchain_core.exceptions import (
    ContextOverflowError,
    ModelAuthenticationError,
    ModelInvalidRequestError,
    ModelNotFoundError,
    ModelRateLimitError,
)
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.messages.tool import invalid_tool_call, tool_call
from langchain_google_genai.chat_models import (
    GoogleContextOverflowError,
    GoogleInvalidRequestError,
    _handle_client_error,
)
from langchain_openai.chat_models.base import (
    OpenAIContextOverflowError,
    OpenAIInvalidRequestError,
    _convert_dict_to_message,
)
from pydantic import ValidationError

from agent.assistant import (
    AttemptHistory,
    AttemptKind,
    ClassificationAnswer,
    ClassificationAttempt,
    ClassificationRequest,
    ClassificationRound,
    ClassificationRoundResult,
    ModelCallLog,
    ModelCallOutcome,
    RoundStop,
    Triage,
    Unclassified,
    classification_round,
)
from agent.assistant.classification_round import REQUEST_ERRORS
from agent.models import PROVIDERS, ModelTask, ReasoningEffort
from agent.storage import DatabaseError

# A refusal as langchain-anthropic reports it.
REFUSAL = AIMessage(
    "",
    response_metadata={
        "model_provider": "anthropic",
        "finish_reason": "refusal",
        "normalized_finish_reason": "refusal",
        "stop_reason": "refusal",
        "stop_details": {"category": "cyber", "explanation": None, "type": "refusal"},
    },
)


class History(AttemptHistory):
    def __init__(self, *attempts):
        self.added = list(attempts)

    def attempts(self, advisory_id, fingerprint):
        return [
            a for a in self.added if (a.advisory_id, a.fingerprint) == (advisory_id, fingerprint)
        ]

    def add(self, attempt):
        self.added.append(attempt)


def request(advisory_id, fingerprint="f1", group=0):
    data = json.dumps({"id": advisory_id, "summary": "Heap overflow"})
    return ClassificationRequest(advisory_id, fingerprint, (HumanMessage(data),), group)


def answer(triage="check_needed", **more):
    return call("ClassificationAnswer", triage=triage, **more)


def call(name, **args):
    return AIMessage("", tool_calls=[tool_call(name=name, args=args, id="call-1")])


def run(spec, history, *requests, **limits):
    return asyncio.run(ClassificationRound(spec, history, **limits).run(requests))


def ids(attempts):
    return [attempt.advisory_id for attempt in attempts]


def test_an_answer_is_classified_at_the_classification_effort(add_model):
    spec = add_model("a", answer(reason="Only with mod_proxy on"), supports_effort=True)
    history = History()
    result = run(spec, history, request("GHSA-1"))
    expected = ClassificationAnswer(triage=Triage.CHECK_NEEDED, reason="Only with mod_proxy on")
    assert result == ClassificationRoundResult(
        classified=(ClassificationAttempt.answered("GHSA-1", "f1", expected),)
    )
    assert history.added == list(result.classified)
    assert add_model.sent == [list(request("GHSA-1").messages)]
    assert add_model.efforts == ["low"], "the effort is kept with the tool bound"


def test_an_answer_needs_no_reason(add_model):
    result = run(add_model("a", answer("no_further_check")), History(), request("GHSA-1"))
    [attempt] = result.classified
    assert attempt.answer == ClassificationAnswer(triage=Triage.NO_FURTHER_CHECK)


def test_a_refusal_is_kept_and_the_round_goes_on(add_model):
    spec = add_model("a", REFUSAL, answer())
    add_model("b", answer(), answer())
    history = History()
    result = run(spec, history, request("GHSA-1"), request("GHSA-2"))
    refused = ClassificationAttempt("GHSA-1", "f1", AttemptKind.REFUSAL, refusal_reason="cyber")
    assert result.unclassified == (Unclassified(refused, 1),)
    assert ids(result.classified) == ["GHSA-2"]
    assert len(add_model.sent) == 2, "one call each: no retry, no other model"
    assert history.added == [refused, *result.classified]


@pytest.mark.parametrize(
    "reply, reason",
    [
        (
            AIMessage(
                "",
                additional_kwargs={"refusal": "I can't help with that."},
                response_metadata={
                    "model_provider": "openai",
                    "finish_reason": "stop",
                    "normalized_finish_reason": "refusal",
                },
            ),
            "I can't help with that.",
        ),
        (
            AIMessage(
                "",
                response_metadata={
                    "model_provider": "google_genai",
                    "finish_reason": "SAFETY",
                    "normalized_finish_reason": "refusal",
                },
            ),
            "SAFETY",
        ),
    ],
    ids=["openai", "google_genai"],
)
def test_other_providers_refusals_are_refusals(add_model, reply, reason):
    result = run(add_model("a", reply), History(), request("GHSA-1"))
    refused = ClassificationAttempt("GHSA-1", "f1", AttemptKind.REFUSAL, refusal_reason=reason)
    assert result.unclassified == (Unclassified(refused, 1),)


def test_a_refusal_the_check_misses_is_still_a_refusal(add_model, monkeypatch):
    """The answer parser finds it then, and it must not end the round."""
    monkeypatch.setattr(classification_round, "refusal_reason", lambda message: None)
    history = History()
    result = run(add_model("a", REFUSAL, answer()), history, request("GHSA-1"), request("GHSA-2"))
    reason = "Model refused to produce the requested output (category='cyber')"
    refused = ClassificationAttempt("GHSA-1", "f1", AttemptKind.REFUSAL, refusal_reason=reason)
    assert result.unclassified == (Unclassified(refused, 1),)
    assert ids(result.classified) == ["GHSA-2"]
    assert history.added[0] == refused


@pytest.mark.parametrize(
    "reply, kept",
    [
        (AIMessage("check_needed, I think"), "check_needed, I think"),
        (
            AIMessage(
                "I think check_needed",
                tool_calls=[tool_call(name="write_check", args={"triage": "check_needed"}, id="1")],
            ),
            'I think check_needed\n[{"name": "write_check", "args": {"triage": "check_needed"}}]',
        ),
        (
            answer("probably_fine"),
            '[{"name": "ClassificationAnswer", "args": {"triage": "probably_fine"}}]',
        ),
        (
            call("ClassificationAnswer", reason="No triage"),
            '[{"name": "ClassificationAnswer", "args": {"reason": "No triage"}}]',
        ),
        (
            call("write_check", triage="check_needed"),
            '[{"name": "write_check", "args": {"triage": "check_needed"}}]',
        ),
        (
            AIMessage(
                "Here:",
                invalid_tool_calls=[
                    invalid_tool_call(name="ClassificationAnswer", args='{"tri', id="call-1")
                ],
            ),
            'Here:\n[{"name": "ClassificationAnswer", "args": "{\\"tri"}]',
        ),
        (
            answer("판단 불가"),
            '[{"name": "ClassificationAnswer", "args": {"triage": "판단 불가"}}]',
        ),
        (
            AIMessage(
                [
                    {"type": "thinking", "thinking": "My private plan", "signature": "s"},
                    {"type": "text", "text": "check_needed"},
                ],
                response_metadata={"model_provider": "anthropic"},
            ),
            "check_needed",
        ),
        (
            AIMessage(
                "",
                tool_calls=[
                    tool_call(name="ClassificationAnswer", args={"triage": "check_needed"}, id="1"),
                    tool_call(
                        name="ClassificationAnswer", args={"triage": "no_further_check"}, id="2"
                    ),
                ],
            ),
            (
                '[{"name": "ClassificationAnswer", "args": {"triage": "check_needed"}}, '
                '{"name": "ClassificationAnswer", "args": {"triage": "no_further_check"}}]'
            ),
        ),
        (
            AIMessage(
                "",
                tool_calls=[
                    tool_call(name="write_check", args={"triage": "check_needed"}, id="1"),
                    tool_call(name="ClassificationAnswer", args={"triage": "check_needed"}, id="2"),
                ],
            ),
            (
                '[{"name": "write_check", "args": {"triage": "check_needed"}}, '
                '{"name": "ClassificationAnswer", "args": {"triage": "check_needed"}}]'
            ),
        ),
        (
            AIMessage(
                "",
                tool_calls=[
                    tool_call(name="ClassificationAnswer", args={"triage": "check_needed"}, id="1")
                ],
                invalid_tool_calls=[
                    invalid_tool_call(name="ClassificationAnswer", args='{"tri', id="2")
                ],
            ),
            (
                '[{"name": "ClassificationAnswer", "args": {"triage": "check_needed"}}, '
                '{"name": "ClassificationAnswer", "args": "{\\"tri"}]'
            ),
        ),
    ],
    ids=[
        "text",
        "text and another tool",
        "other value",
        "no triage",
        "other tool",
        "broken arguments",
        "korean value",
        "thinking",
        "two answers",
        "another tool first",
        "an answer and a broken one",
    ],
)
def test_a_reply_outside_the_three_answers_is_kept(add_model, reply, kept):
    spec = add_model("a", reply, answer())
    history = History()
    result = run(spec, history, request("GHSA-1"), request("GHSA-2"))
    invalid = ClassificationAttempt("GHSA-1", "f1", AttemptKind.INVALID, returned_text=kept)
    assert result.unclassified == (Unclassified(invalid, 1),)
    assert ids(result.classified) == ["GHSA-2"], "no default answer, and the round goes on"
    assert history.added[0] == invalid


def test_only_the_start_of_a_long_reply_is_kept(add_model):
    reply = AIMessage("앞" * 2000 + "뒤" * 3000)
    result = run(add_model("a", reply), History(), request("GHSA-1"))
    [failed] = result.unclassified
    assert failed.attempt.returned_text == "앞" * 2000


def openai_reply(arguments):
    """What langchain-openai raises when the tool call arguments are JSON but not an object."""
    with pytest.raises(ValidationError) as raised:
        _convert_dict_to_message(
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": "call-1",
                        "type": "function",
                        "function": {"name": "ClassificationAnswer", "arguments": arguments},
                    }
                ],
            }
        )
    return raised.value


@pytest.mark.parametrize(
    "arguments, kept",
    [
        ('"check_needed"', '[{"args": "check_needed"}]'),
        ('["check_needed"]', '[{"args": ["check_needed"]}]'),
        ("42", '[{"args": 42}]'),
    ],
)
def test_arguments_that_are_not_an_object_are_outside_the_three_answers(add_model, arguments, kept):
    """langchain-openai fails inside the call for these, so no reply comes back, only an error."""
    spec = add_model("a", openai_reply(arguments), answer())
    history = History()
    result = run(spec, history, request("GHSA-1"), request("GHSA-2"))
    invalid = ClassificationAttempt("GHSA-1", "f1", AttemptKind.INVALID, returned_text=kept)
    assert result.unclassified == (Unclassified(invalid, 1),)
    assert ids(result.classified) == ["GHSA-2"]
    assert history.added[0] == invalid


def test_another_validation_error_is_an_error(add_model):
    with pytest.raises(ValidationError) as raised:
        ClassificationAnswer(triage="probably_fine")
    result = run(add_model("a", raised.value), History(), request("GHSA-1"))
    [failed] = result.unclassified
    assert failed.attempt.kind is AttemptKind.ERROR
    assert failed.attempt.error_type == "ValidationError"


UNSTORABLE = "a\x00b\ud800c\U0001f600"
STORED = "a\ufffdb\ufffdc\U0001f600"


@pytest.mark.parametrize(
    "attempt, field",
    [
        (
            ClassificationAttempt.answered(
                "GHSA-1", "f1", ClassificationAnswer(triage=Triage.CHECK_NEEDED, reason=UNSTORABLE)
            ),
            lambda attempt: attempt.answer.reason,
        ),
        (ClassificationAttempt.invalid("GHSA-1", "f1", UNSTORABLE), lambda a: a.returned_text),
        (ClassificationAttempt.refused("GHSA-1", "f1", UNSTORABLE), lambda a: a.refusal_reason),
    ],
    ids=["reason", "returned text", "refusal reason"],
)
def test_text_the_history_cannot_save_is_replaced(attempt, field):
    """PostgreSQL text cannot hold NUL, and UTF-8 cannot hold a lone surrogate."""
    assert field(attempt) == STORED


class DatabaseLikeHistory(History):
    """Refuses text as the database would."""

    def add(self, attempt):
        answer = attempt.answer
        for text in (attempt.returned_text, attempt.refusal_reason, answer and answer.reason):
            if text is not None:
                if "\x00" in text:
                    raise ValueError("PostgreSQL text fields cannot contain NUL (0x00) bytes")
                text.encode("utf-8")  # A lone surrogate raises UnicodeEncodeError.
        super().add(attempt)


def test_a_reply_with_text_the_history_cannot_save_does_not_end_the_round(add_model):
    spec = add_model(
        "a", answer(reason=UNSTORABLE), AIMessage(UNSTORABLE), answer(), supports_effort=True
    )
    history = DatabaseLikeHistory()
    result = run(spec, history, *(request(f"GHSA-{n}") for n in range(1, 4)))
    assert ids(result.classified) == ["GHSA-1", "GHSA-3"]
    assert result.classified[0].answer.reason == STORED
    assert result.unclassified[0].attempt.returned_text == STORED
    assert len(history.added) == 3


def test_the_history_is_kept_before_the_call(add_model):
    """If saving the history fails, the round ends before model_calls says it was asked."""
    kept = []

    class Ordered(History):
        def add(self, attempt):
            kept.append("history")

    calls = calls_log()
    calls.add.side_effect = lambda record: kept.append("call")
    run(add_model("a", answer(), answer()), Ordered(), request("1"), request("2"), calls=calls)
    assert kept == ["history", "call", "history", "call"]


def test_an_error_keeps_only_its_type(add_model):
    error = ConnectionError("POST https://hooks.example.com/T0/secret-token refused")
    spec = add_model("a", error, answer())
    history = History()
    result = run(spec, history, request("GHSA-1"), request("GHSA-2"))
    failed = ClassificationAttempt("GHSA-1", "f1", AttemptKind.ERROR, error_type="ConnectionError")
    assert result.unclassified == (Unclassified(failed, 0),)
    assert ids(result.classified) == ["GHSA-2"]
    assert history.added[0] == failed
    assert "secret-token" not in repr(history.added) + repr(result)


@pytest.mark.parametrize("error", [RuntimeError, KeyError])
def test_a_failing_refusal_check_is_an_error(add_model, monkeypatch, error):
    def refusal_reason(message):
        raise error("Unexpected reply from https://api.example.com/?key=secret")

    monkeypatch.setattr(classification_round, "refusal_reason", refusal_reason)
    history = History()
    result = run(add_model("a", answer(), answer()), history, request("GHSA-1"), request("GHSA-2"))
    assert [u.attempt.error_type for u in result.unclassified] == [error.__name__] * 2
    assert "secret" not in repr(history.added)


def test_three_failures_with_one_fingerprint_need_a_person(add_model):
    spec = add_model("a", AIMessage("one"), REFUSAL, AIMessage("three"), answer())
    history = History()
    rounds = [run(spec, history, request("GHSA-1")) for _ in range(3)]
    assert [r.unclassified[0].failures_in_a_row for r in rounds[:2]] == [1, 2]
    person = Unclassified(ClassificationAttempt.invalid("GHSA-1", "f1", "three"), 3)
    assert rounds[2] == ClassificationRoundResult(needs_person=(person,))

    later = run(spec, history, request("GHSA-1"))
    assert later == ClassificationRoundResult(needs_person=(person,))
    assert len(add_model.sent) == 3, "not asked again"
    assert len(history.added) == 3


def test_a_person_sees_the_last_reply_not_a_later_error(add_model):
    one = ClassificationAttempt.invalid("GHSA-1", "f1", "one")
    two = ClassificationAttempt.invalid("GHSA-1", "f1", "two")
    failed = ClassificationAttempt.failed("GHSA-1", "f1", "TimeoutError")
    history = History(one, two, failed)
    result = run(add_model("a", answer()), history, request("GHSA-1"), failures_before_person=2)
    assert result == ClassificationRoundResult(needs_person=(Unclassified(two, 2),))


def test_a_new_fingerprint_is_asked_again(add_model):
    history = History(*[ClassificationAttempt.invalid("GHSA-1", "old", "?")] * 3)
    result = run(add_model("a", answer()), history, request("GHSA-1", "new"))
    assert [a.fingerprint for a in result.classified] == ["new"]


def test_errors_do_not_count_toward_a_person(add_model):
    invalid = ClassificationAttempt.invalid("GHSA-1", "f1", "?")
    failed = ClassificationAttempt.failed("GHSA-1", "f1", "TimeoutError")
    history = History(invalid, failed, invalid, failed, failed)
    spec = add_model("a", TimeoutError(), AIMessage("again"))
    first = run(spec, history, request("GHSA-1"))
    assert first.unclassified == (Unclassified(failed, 2),)
    second = run(spec, history, request("GHSA-1"))
    assert second.needs_person[0].failures_in_a_row == 3


def test_an_answer_starts_the_count_again(add_model):
    invalid = ClassificationAttempt.invalid("GHSA-1", "f1", "?")
    answered = ClassificationAttempt.answered(
        "GHSA-1", "f1", ClassificationAnswer(triage="check_needed")
    )
    history = History(invalid, invalid, answered)
    result = run(add_model("a", AIMessage("?")), history, request("GHSA-1"))
    assert result.unclassified == (Unclassified(invalid, 1),)


def test_errors_in_a_row_stop_the_round(add_model):
    spec = add_model("a", TimeoutError(), TimeoutError(), TimeoutError(), answer())
    history = History()
    requests = [request(f"GHSA-{n}") for n in range(1, 6)]
    result = run(spec, history, *requests)
    assert result.stopped is RoundStop.ERRORS_IN_A_ROW
    assert result.not_asked == ("GHSA-4", "GHSA-5")
    assert [u.attempt.error_type for u in result.unclassified] == ["TimeoutError"] * 3
    assert len(add_model.sent) == 3
    assert ids(history.added) == ["GHSA-1", "GHSA-2", "GHSA-3"], "nothing kept for the rest"


def test_answers_before_errors_in_a_row_are_kept(add_model):
    spec = add_model("a", answer(), TimeoutError(), TimeoutError(), TimeoutError())
    history = History()
    result = run(spec, history, *(request(f"GHSA-{n}") for n in range(1, 6)))
    assert ids(result.classified) == ["GHSA-1"]
    assert result.not_asked == ("GHSA-5",)
    assert history.added[0] == result.classified[0]


def test_vulnerabilities_that_failed_with_errors_are_asked_last(add_model):
    """Such as those whose data is too long for the model, every time."""
    history = History(
        *(
            ClassificationAttempt.failed(
                f"GHSA-{n}", "f1", "AnthropicContextOverflowError", caused_by_request=True
            )
            for n in (1, 2, 3)
        )
    )
    spec = add_model("a", answer(), answer(), *[TimeoutError()] * 3)
    result = run(spec, history, *(request(f"GHSA-{n}") for n in range(1, 6)))
    assert ids(result.classified) == ["GHSA-4", "GHSA-5"], "new ones are not left behind"
    assert ids(u.attempt for u in result.unclassified) == ["GHSA-1", "GHSA-2", "GHSA-3"]
    assert result.stopped is None, "everything was asked"
    assert result.not_asked == ()


def test_the_order_is_kept_among_equal_errors_in_a_row(add_model):
    failed = ClassificationAttempt.failed
    history = History(
        failed("GHSA-1", "f1", "TimeoutError"),
        failed("GHSA-1", "f1", "TimeoutError"),
        failed("GHSA-3", "f1", "TimeoutError"),
        failed("GHSA-5", "f1", "TimeoutError"),
        ClassificationAttempt.invalid("GHSA-5", "f1", "?"),
    )
    spec = add_model("a", *[AIMessage("?")] * 5)
    order = ["GHSA-4", "GHSA-1", "GHSA-5", "GHSA-3", "GHSA-2"]
    result = run(spec, history, *(request(advisory) for advisory in order))
    asked = ["GHSA-4", "GHSA-5", "GHSA-2", "GHSA-3", "GHSA-1"]
    assert ids(u.attempt for u in result.unclassified) == asked, "only errors at the end count"


def test_a_lower_group_is_asked_first_even_after_errors(add_model):
    """New vulnerabilities before those only in KEV (12/16, #49), errors last in each group."""
    failed = ClassificationAttempt.failed
    history = History(failed("NEW-1", "f1", "TimeoutError"), failed("KEV-1", "f1", "TimeoutError"))
    spec = add_model("a", *[AIMessage("?")] * 4)
    given = [
        request("KEV-1", group=1),
        request("KEV-2", group=1),
        request("NEW-1", group=0),
        request("NEW-2", group=0),
    ]
    result = run(spec, history, *given)
    asked = ["NEW-2", "NEW-1", "KEV-2", "KEV-1"]
    assert ids(u.attempt for u in result.unclassified) == asked


def test_the_limit_takes_the_lower_group_first(add_model):
    failed = ClassificationAttempt.failed("NEW-1", "f1", "TimeoutError")
    spec = add_model("a", answer())
    given = [request("KEV-1", group=1), request("NEW-1", group=0)]
    result = run(spec, History(failed), *given, max_asked=1)
    assert ids(result.classified) == ["NEW-1"]
    assert result.not_asked == ("KEV-1",)


def test_errors_on_the_last_vulnerabilities_do_not_stop_the_round(add_model):
    spec = add_model("a", answer(), *[TimeoutError()] * 3)
    result = run(spec, History(), *(request(f"GHSA-{n}") for n in range(1, 5)))
    assert result.stopped is None
    assert result.not_asked == ()
    assert len(result.unclassified) == 3


def test_a_vulnerability_that_needs_a_person_is_reported_when_the_round_stops(add_model):
    history = History(*[ClassificationAttempt.invalid("GHSA-5", "f1", "?")] * 3)
    spec = add_model("a", *[TimeoutError()] * 3)
    result = run(spec, history, *(request(f"GHSA-{n}") for n in range(1, 6)))
    assert result.stopped is RoundStop.ERRORS_IN_A_ROW
    assert ids(u.attempt for u in result.needs_person) == ["GHSA-5"]
    assert result.not_asked == ("GHSA-4",)


@pytest.mark.parametrize("between", [answer(), REFUSAL, AIMessage("?")])
def test_any_reply_ends_errors_in_a_row(add_model, between):
    spec = add_model("a", TimeoutError(), TimeoutError(), between, TimeoutError(), TimeoutError())
    result = run(spec, History(), *(request(f"GHSA-{n}") for n in range(1, 6)))
    assert result.stopped is None
    assert result.not_asked == ()
    assert len(add_model.sent) == 5


def test_a_vulnerability_that_needs_a_person_does_not_end_errors_in_a_row(add_model):
    history = History(*[ClassificationAttempt.invalid("GHSA-2", "f1", "?")] * 3)
    spec = add_model("a", TimeoutError(), TimeoutError(), TimeoutError(), answer())
    requests = [request(f"GHSA-{n}") for n in range(1, 6)]
    result = run(spec, history, *requests)
    assert ids(u.attempt for u in result.needs_person) == ["GHSA-2"]
    assert result.stopped is RoundStop.ERRORS_IN_A_ROW
    assert result.not_asked == ("GHSA-5",)


def test_the_limits_can_be_changed(add_model):
    spec = add_model("a", AIMessage("?"), TimeoutError())
    history = History()
    result = run(
        spec,
        history,
        request("GHSA-1"),
        request("GHSA-2"),
        request("GHSA-3"),
        failures_before_person=1,
        errors_before_stop=1,
    )
    assert ids(u.attempt for u in result.needs_person) == ["GHSA-1"]
    assert ids(u.attempt for u in result.unclassified) == ["GHSA-2"]
    assert result.not_asked == ("GHSA-3",)


@pytest.mark.parametrize(
    "limits", [{"failures_before_person": 0}, {"errors_before_stop": 0}, {"max_asked": 0}]
)
def test_the_limits_are_at_least_one(limits):
    with pytest.raises(ValueError, match="at least 1"):
        ClassificationRound("a:model", History(), **limits)


@pytest.mark.parametrize(
    "settings, message",
    [({"timeout": 0}, "more than 0"), ({"max_retries": -1}, "fewer than 0")],
)
def test_the_call_settings_are_checked(settings, message):
    with pytest.raises(ValueError, match=message):
        ClassificationRound("a:model", History(), **settings)


@pytest.mark.parametrize("spec", [None, "", "nowhere:model"])
def test_without_a_model_nothing_is_asked(spec):
    history = History()
    result = run(spec, history, request("GHSA-1"), request("GHSA-2"))
    assert result == ClassificationRoundResult(
        not_asked=("GHSA-1", "GHSA-2"), stopped=RoundStop.NO_MODEL
    )
    assert history.added == []


def test_without_a_model_a_vulnerability_still_needs_a_person():
    person = ClassificationAttempt.invalid("GHSA-1", "f1", "?")
    history = History(*[person] * 3)
    result = run(None, history, request("GHSA-1"), request("GHSA-2"))
    assert result == ClassificationRoundResult(
        needs_person=(Unclassified(person, 3),),
        not_asked=("GHSA-2",),
        stopped=RoundStop.NO_MODEL,
    )


def test_a_model_without_its_key_is_no_model(add_model, monkeypatch):
    spec = add_model("a", answer())
    monkeypatch.setattr(PROVIDERS["a"], "missing_setting", lambda: "A_API_KEY")
    history = History()
    result = run(spec, history, request("GHSA-1"))
    assert result.stopped is RoundStop.NO_MODEL
    assert add_model.sent == []
    assert history.added == []


@pytest.mark.parametrize("with_model", [True, False])
def test_a_vulnerability_is_asked_once_per_round(add_model, with_model):
    spec = add_model("a", answer(), answer()) if with_model else None
    with pytest.raises(ValueError, match="only once"):
        run(spec, History(), request("GHSA-1"), request("GHSA-1"))
    assert add_model.sent == []


def test_the_tool_is_offered_not_forced(monkeypatch):
    """Claude Opus 5.5, Sonnet 5.5 and Fable 5.1 and later reject forced tool use."""
    monkeypatch.setenv("ANTHROPIC_API_KEY", "placeholder")
    model, effort = ClassificationRound("anthropic:claude-opus-5-5", History())._model()
    assert effort is ReasoningEffort.LOW
    payload = model.bound._get_request_payload([HumanMessage("Hi")], **model.kwargs)
    assert payload["thinking"]["type"] == "adaptive"
    assert payload["output_config"] == {"effort": "low"}
    assert payload["tool_choice"] == {"type": "auto"}
    assert [tool["name"] for tool in payload["tools"]] == ["ClassificationAnswer"]


@pytest.mark.parametrize(
    "error",
    [ModelInvalidRequestError("Bad request"), ContextOverflowError("Prompt is too long")],
    ids=["invalid request", "too long"],
)
def test_an_error_caused_by_the_request_counts_toward_a_person(add_model, error):
    """12/16 decision on #90: otherwise it is asked again every round, at a cost every time."""
    invalid = ClassificationAttempt.invalid("GHSA-1", "f1", "?")
    history = History(invalid, invalid)
    result = run(add_model("a", error), history, request("GHSA-1"))
    failed = ClassificationAttempt.failed(
        "GHSA-1", "f1", type(error).__name__, caused_by_request=True
    )
    assert result == ClassificationRoundResult(needs_person=(Unclassified(failed, 3),))
    assert history.added[-1] == failed

    later = run(add_model("b", answer()), history, request("GHSA-1"))
    assert later.needs_person == (Unclassified(failed, 3),), "the person sees the error type"
    assert add_model.sent == [list(request("GHSA-1").messages)], "not asked again"


def test_errors_caused_by_the_request_count_by_themselves(add_model):
    spec = add_model("a", *[ContextOverflowError("Prompt is too long")] * 3, answer())
    history = History()
    rounds = [run(spec, history, request("GHSA-1")) for _ in range(4)]
    assert [r.unclassified[0].failures_in_a_row for r in rounds[:2]] == [1, 2]
    assert rounds[2].needs_person[0].failures_in_a_row == 3
    assert rounds[3] == rounds[2], "not asked a fourth time"
    assert len(add_model.sent) == 3


@pytest.mark.parametrize(
    "error",
    [
        TimeoutError(),
        ConnectionError(),
        ModelAuthenticationError("Bad key"),
        ModelRateLimitError("Slow down"),
        ModelNotFoundError("No such model"),
    ],
    ids=["timeout", "connection", "key", "rate limit", "unknown model"],
)
def test_other_errors_do_not_count_toward_a_person(add_model, error):
    invalid = ClassificationAttempt.invalid("GHSA-1", "f1", "?")
    result = run(add_model("a", error), History(invalid, invalid), request("GHSA-1"))
    [failed] = result.unclassified
    assert failed.failures_in_a_row == 2
    assert not failed.attempt.caused_by_request


@pytest.mark.parametrize(
    "error",
    [
        AnthropicInvalidRequestError,
        AnthropicContextOverflowError,
        OpenAIInvalidRequestError,
        OpenAIContextOverflowError,
        GoogleInvalidRequestError,
        GoogleContextOverflowError,
    ],
)
def test_the_providers_errors_caused_by_the_request_are_known(error):
    """The integrations in requirements-lock.txt raise LangChain's classes for them."""
    assert issubclass(error, REQUEST_ERRORS)


def google_error(status, message, *details):
    """The error langchain-google-genai raises for Google's HTTP 400 answer."""
    body = {"error": {"code": 400, "message": message, "status": status, "details": [*details]}}
    with pytest.raises(Exception) as raised:
        _handle_client_error(ClientError(400, body), {"model": "gemini-4-neon"})
    return raised.value


def error_info(reason):
    return {
        "@type": "type.googleapis.com/google.rpc.ErrorInfo",
        "reason": reason,
        "domain": "googleapis.com",
        "metadata": {"service": "generativelanguage.googleapis.com"},
    }


@pytest.mark.parametrize(
    "error, caused",
    [
        (google_error("INVALID_ARGUMENT", "API key not valid.", error_info("API_KEY_INVALID")), 0),
        (google_error("INVALID_ARGUMENT", "API key expired.", error_info("API_KEY_INVALID")), 0),
        (google_error("FAILED_PRECONDITION", "User location is not supported."), 0),
        (google_error("INVALID_ARGUMENT", "Request contains an invalid argument."), 1),
        (google_error("INVALID_ARGUMENT", "The input token count exceeds the token limit."), 1),
    ],
    ids=["wrong key", "expired key", "region", "invalid request", "too long"],
)
def test_googles_account_errors_are_not_caused_by_the_request(add_model, error, caused):
    """Google answers these with HTTP 400 too; they are not the vulnerability's fault."""
    assert isinstance(error, REQUEST_ERRORS)
    result = run(add_model("a", error), History(), request("GHSA-1"))
    [failed] = result.unclassified
    assert failed.attempt.caused_by_request is bool(caused)
    assert failed.failures_in_a_row == caused


def test_a_timeout_of_a_provider_is_not_caused_by_the_request():
    assert not issubclass(AnthropicTimeoutError, REQUEST_ERRORS)


def test_an_error_that_needs_a_person_still_counts_toward_errors_in_a_row(add_model):
    """It is an error of the provider all the same, and the round should not keep calling."""
    history = History(*[ClassificationAttempt.invalid("GHSA-1", "f1", "?")] * 2)
    spec = add_model("a", ModelInvalidRequestError("Bad request"), TimeoutError(), TimeoutError())
    result = run(spec, history, *(request(f"GHSA-{n}") for n in range(1, 5)))
    assert ids(u.attempt for u in result.needs_person) == ["GHSA-1"]
    assert ids(u.attempt for u in result.unclassified) == ["GHSA-2", "GHSA-3"]
    assert result.stopped is RoundStop.ERRORS_IN_A_ROW
    assert result.not_asked == ("GHSA-4",)


def test_a_round_asks_no_more_than_its_limit(add_model):
    """12/16 decision on #49. The rest wait for the next round, in the order given."""
    history = History(*[ClassificationAttempt.invalid("GHSA-1", "f1", "?")] * 3)
    spec = add_model("a", answer(), answer(), answer())
    requests = [request(f"GHSA-{n}") for n in range(1, 6)]
    result = run(spec, history, *requests, max_asked=2)
    assert ids(result.classified) == ["GHSA-2", "GHSA-3"], "one that needs a person is not asked"
    assert ids(u.attempt for u in result.needs_person) == ["GHSA-1"]
    assert result.not_asked == ("GHSA-4", "GHSA-5")
    assert result.stopped is RoundStop.LIMIT
    assert len(add_model.sent) == 2


def test_the_limit_takes_those_without_errors_first(add_model):
    failed = ClassificationAttempt.failed("GHSA-1", "f1", "TimeoutError")
    spec = add_model("a", answer(), answer())
    result = run(spec, History(failed), request("GHSA-1"), request("GHSA-2"), max_asked=1)
    assert ids(result.classified) == ["GHSA-2"]
    assert result.not_asked == ("GHSA-1",)


def test_a_round_under_its_limit_did_not_stop(add_model):
    spec = add_model("a", answer(), answer())
    result = run(spec, History(), request("GHSA-1"), request("GHSA-2"), max_asked=2)
    assert result.stopped is None
    assert result.not_asked == ()


def test_errors_in_a_row_within_the_limit_stop_the_round(add_model):
    spec = add_model("a", *[TimeoutError()] * 3)
    requests = [request(f"GHSA-{n}") for n in range(1, 7)]
    result = run(spec, History(), *requests, max_asked=4)
    assert result.stopped is RoundStop.ERRORS_IN_A_ROW
    assert result.not_asked == ("GHSA-4", "GHSA-5", "GHSA-6")


def test_errors_on_the_last_one_within_the_limit_do_not_stop_the_round(add_model):
    spec = add_model("a", *[TimeoutError()] * 3)
    requests = [request(f"GHSA-{n}") for n in range(1, 6)]
    result = run(spec, History(), *requests, max_asked=3)
    assert result.stopped is RoundStop.LIMIT, "the limit, not the errors, left the rest"
    assert result.not_asked == ("GHSA-4", "GHSA-5")


def test_without_a_model_the_limit_does_not_matter():
    requests = [request(f"GHSA-{n}") for n in range(1, 4)]
    result = run(None, History(), *requests, max_asked=1)
    assert result.not_asked == ("GHSA-1", "GHSA-2", "GHSA-3")
    assert result.stopped is RoundStop.NO_MODEL


def test_the_timeout_and_retries_go_to_the_provider(add_model):
    spec = add_model("a", answer())
    run(spec, History(), request("GHSA-1"), timeout=120, max_retries=1)
    assert add_model.created == [{"timeout": 120, "max_retries": 1}]


def test_without_a_timeout_the_provider_keeps_its_own(add_model):
    run(add_model("a", answer()), History(), request("GHSA-1"))
    assert add_model.created == [{}]


@pytest.mark.parametrize(
    "spec, key, field",
    [
        ("anthropic:claude-opus-5-5", "ANTHROPIC_API_KEY", "default_request_timeout"),
        ("openai:gpt-6.3-astra", "OPENAI_API_KEY", "request_timeout"),
        ("google_genai:gemini-4-neon", "GOOGLE_API_KEY", "timeout"),
    ],
)
def test_the_hosted_providers_take_the_timeout(monkeypatch, spec, key, field):
    monkeypatch.setenv(key, "placeholder")
    model, _ = ClassificationRound(spec, History(), timeout=120, max_retries=1)._model()
    assert getattr(model.bound, field) == 120
    # langchain-google-genai counts the first call among its retries (attempts).
    assert model.bound.max_retries == (2 if spec.startswith("google_genai:") else 1)


def test_google_is_not_asked_again_without_retries(monkeypatch):
    """0 attempts would mean the Google SDK's default of five more."""
    monkeypatch.setenv("GOOGLE_API_KEY", "placeholder")
    spec = "google_genai:gemini-4-neon"
    model, _ = ClassificationRound(spec, History(), max_retries=0)._model()
    assert model.bound.max_retries == 1


def calls_log():
    return create_autospec(ModelCallLog, instance=True)


def test_each_call_is_kept_without_its_body(add_model):
    """#87: which model answered each attempt, and how (pang789789, 12/16)."""
    usage = {"input_tokens": 120, "output_tokens": 15, "total_tokens": 135}
    replies = [
        AIMessage("", tool_calls=answer().tool_calls, usage_metadata=usage),
        AIMessage("?", usage_metadata=usage),
        REFUSAL,
        TimeoutError(),
    ]
    spec = add_model("a", *replies, supports_effort=True)
    calls = calls_log()
    before = datetime.now(UTC)
    run(spec, History(), *(request(f"GHSA-{n}") for n in range(1, 5)), calls=calls)
    records = [c.args[0] for c in calls.add.call_args_list]
    assert [r.outcome for r in records] == [
        ModelCallOutcome.ANSWER,
        ModelCallOutcome.ANSWER,
        ModelCallOutcome.REFUSAL,
        ModelCallOutcome.ERROR,
    ], "an invalid reply was answered by the provider; the history says it was invalid"
    assert [(r.input_tokens, r.output_tokens) for r in records] == [
        (120, 15),
        (120, 15),
        (0, 0),
        (0, 0),
    ]
    for record in records:
        assert (record.task, record.provider, record.model) == (ModelTask.CLASSIFY, "a", "model")
        assert record.effort is ReasoningEffort.LOW
        assert record.conversation_id is None and record.message_id is None
        assert record.at >= before and record.duration_ms >= 0


def test_a_call_without_an_effort_is_kept_without_one(add_model):
    calls = calls_log()
    run(add_model("a", answer()), History(), request("GHSA-1"), calls=calls)
    [record] = [c.args[0] for c in calls.add.call_args_list]
    assert record.effort is None


def test_nothing_is_kept_without_a_model():
    calls = calls_log()
    run(None, History(), request("GHSA-1"), calls=calls)
    calls.add.assert_not_called()


def test_a_call_is_kept_in_model_calls(add_model, database, empty_database):
    """The outcomes fit the table's check, and a call outside a conversation has none."""
    spec = add_model("a", answer(), AIMessage("?"), REFUSAL, TimeoutError(), supports_effort=True)
    log = ModelCallLog(database)
    run(spec, History(), *(request(f"GHSA-{n}") for n in range(1, 5)), calls=log)
    with database.transaction() as connection:
        rows = connection.execute(
            "SELECT task, provider, model, outcome, effort, conversation_id"
            " FROM model_calls ORDER BY at, id"
        ).fetchall()
    assert rows == [
        ("classify", "a", "model", "answer", "low", None),
        ("classify", "a", "model", "answer", "low", None),
        ("classify", "a", "model", "refusal", "low", None),
        ("classify", "a", "model", "error", "low", None),
    ]


class LongAgoCalls(ModelCallLog):
    """Keeps each call 400 days earlier, in a month without a partition: only model_calls fails."""

    def add(self, call):
        super().add(replace(call, at=call.at - timedelta(days=400)))


def test_a_call_the_database_refuses_does_not_end_the_round(
    add_model, database, empty_database, caplog
):
    """Usage is only a record: the round asks the rest and keeps the history (Crasnec, #110)."""
    spec = add_model("a", answer(), answer(), answer())
    history = History()
    requests = [request(f"GHSA-{n}") for n in range(1, 4)]
    with caplog.at_level(logging.WARNING, logger=classification_round.__name__):
        result = run(spec, history, *requests, calls=LongAgoCalls(database))
    assert ids(result.classified) == ["GHSA-1", "GHSA-2", "GHSA-3"]
    assert result.stopped is None and result.not_asked == ()
    assert ids(history.added) == ["GHSA-1", "GHSA-2", "GHSA-3"]
    assert [(record.name, record.levelname, record.getMessage()) for record in caplog.records] == [
        (
            classification_round.__name__,
            "WARNING",
            "Could not keep a classification call in model_calls (CheckViolation)",
        )
    ] * 3


@pytest.mark.parametrize(
    "error",
    [
        ValueError("Invalid model call: a negative count"),
        LookupError("No such conversation or message"),
        DatabaseError("postgresql://agent:secret-password@db.internal refused"),
    ],
    ids=["wrong value", "unknown conversation", "no database"],
)
def test_a_call_that_cannot_be_kept_does_not_end_the_round(add_model, caplog, error):
    calls = calls_log()
    calls.add.side_effect = error
    spec = add_model("a", answer(), AIMessage("?"), answer())
    history = History()
    with caplog.at_level(logging.WARNING, logger=classification_round.__name__):
        result = run(spec, history, *(request(f"GHSA-{n}") for n in range(1, 4)), calls=calls)
    assert ids(result.classified) == ["GHSA-1", "GHSA-3"]
    assert [failed.attempt.kind for failed in result.unclassified] == [AttemptKind.INVALID]
    assert len(history.added) == calls.add.call_count == 3
    assert type(error).__name__ in caplog.text
    assert "secret-password" not in caplog.text, "only the type: a message can hold the DB URL"
