"""#66: a refusal, an error, an answer outside the three, or no model at all."""

import asyncio
import json

import pytest
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.messages.tool import invalid_tool_call, tool_call

from agent.assistant import (
    AttemptHistory,
    AttemptKind,
    ClassificationAnswer,
    ClassificationAttempt,
    ClassificationRequest,
    ClassificationRound,
    ClassificationRoundResult,
    RoundStop,
    Triage,
    Unclassified,
    model_failure_middleware,
)
from agent.models import PROVIDERS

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


def request(advisory_id, fingerprint="f1"):
    data = json.dumps({"id": advisory_id, "summary": "Heap overflow"})
    return ClassificationRequest(advisory_id, fingerprint, (HumanMessage(data),))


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
    monkeypatch.setattr(model_failure_middleware, "refusal_reason", lambda message: None)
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

    monkeypatch.setattr(model_failure_middleware, "refusal_reason", refusal_reason)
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
    history = History(
        *(
            ClassificationAttempt.failed(f"GHSA-{n}", "f1", "ContextOverflowError")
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


@pytest.mark.parametrize("limits", [{"failures_before_person": 0}, {"errors_before_stop": 0}])
def test_the_limits_are_at_least_one(limits):
    with pytest.raises(ValueError, match="at least 1"):
        ClassificationRound("a:model", History(), **limits)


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
    model = ClassificationRound("anthropic:claude-opus-5-5", History())._model()
    payload = model.bound._get_request_payload([HumanMessage("Hi")], **model.kwargs)
    assert payload["thinking"]["type"] == "adaptive"
    assert payload["output_config"] == {"effort": "low"}
    assert payload["tool_choice"] == {"type": "auto"}
    assert [tool["name"] for tool in payload["tools"]] == ["ClassificationAnswer"]
