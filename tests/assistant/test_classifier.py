import asyncio
from dataclasses import replace
from unittest.mock import create_autospec

import pytest
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage

from agent.advisories import Advisory, AffectedRange
from agent.assistant import (
    ClassificationStore,
    Classifier,
    FailureKind,
    ModelFailureError,
    Triage,
    Unclassified,
)
from agent.scan import Event, EventKind

NGINX = Advisory(
    "CVE-2026-0001",
    "Debian:12",
    "nginx",
    aliases=("DSA-0001-1",),
    summary="Only exploitable when the mail module is enabled",
)
OPENSSL = Advisory("CVE-2026-0002", "Debian:12", "openssl", summary="Buffer overflow")
CURL = Advisory("CVE-2026-0003", "Debian:12", "curl", summary="Use after free")
REFUSAL = AIMessage("", response_metadata={"refusal": "policy"})


def answer(triage, reason="Because"):
    call = {"name": "classify", "args": {"triage": triage, "reason": reason}, "id": "1"}
    return AIMessage("", tool_calls=[call])


@pytest.fixture(autouse=True)
def refusals(monkeypatch):
    """Providers report refusals differently. Here it is response metadata."""
    monkeypatch.setattr(
        "agent.assistant.classifier.refusal_reason",
        lambda message: message.response_metadata.get("refusal"),
    )


@pytest.fixture
def store():
    """A store that keeps the latest classification of each vulnerability in memory."""
    saved = {}
    store = create_autospec(ClassificationStore, instance=True)
    store.get.side_effect = saved.get
    store.save.side_effect = lambda classification: saved.update(
        {classification.advisory_id: classification}
    )
    return store


def test_the_answer_of_the_model_becomes_a_classification(add_model, store):
    classifier = Classifier(add_model("a", answer("check_needed", "Mail module")), store)
    found = asyncio.run(classifier.classify(NGINX))
    assert (found.advisory_id, found.triage, found.reason) == (
        "CVE-2026-0001",
        Triage.CHECK_NEEDED,
        "Mail module",
    )
    assert store.get("CVE-2026-0001") == found


def test_the_model_sees_the_advisory_as_data(add_model, store):
    asyncio.run(Classifier(add_model("a", answer("check_needed")), store).classify(NGINX))
    [[system, user]] = add_model.sent
    assert isinstance(system, SystemMessage) and isinstance(user, HumanMessage)
    assert "mail module" not in system.content
    assert "CVE-2026-0001" in user.content and "mail module" in user.content


def test_the_model_sees_nothing_about_servers(add_model, store):
    """Affected versions are matched by code, so servers and their packages are not sent."""
    event = Event(EventKind.SERVER_CHANGED, (NGINX,), servers=("web1", "db1"))
    model = add_model("a", answer("matching_is_enough"))
    asyncio.run(Classifier(model, store).classify_event(event))
    text = " ".join(str(message.content) for messages in add_model.sent for message in messages)
    assert "web1" not in text and "db1" not in text


def test_each_vulnerability_of_an_event_is_classified_once(add_model, store):
    other_package = Advisory("CVE-2026-0001", "Debian:12", "nginx-core")
    event = Event(EventKind.ADVISORIES_CHANGED, (NGINX, other_package, OPENSSL))
    model = add_model("a", answer("check_needed"), answer("matching_is_enough"))
    sorted_event = asyncio.run(Classifier(model, store).classify_event(event))
    assert [(c.advisory_id, c.triage) for c in sorted_event.classifications] == [
        ("CVE-2026-0001", Triage.CHECK_NEEDED),
        ("CVE-2026-0002", Triage.MATCHING_IS_ENOUGH),
    ]
    assert sorted_event.unclassified == ()
    assert len(add_model.sent) == 2


def test_a_vulnerability_sorted_before_is_not_sent_again(add_model, store):
    """The model has one answer only: a second request would fail."""
    classifier = Classifier(add_model("a", answer("check_needed")), store)
    first = asyncio.run(classifier.classify(NGINX))
    assert asyncio.run(classifier.classify(NGINX)) == first
    assert len(add_model.sent) == 1


def test_a_corrected_advisory_is_sorted_again(add_model, store):
    classifier = Classifier(
        add_model("a", answer("check_needed"), answer("matching_is_enough")), store
    )
    asyncio.run(classifier.classify(NGINX))
    corrected = replace(NGINX, summary="Exploitable in every configuration")
    assert asyncio.run(classifier.classify(corrected)).triage is Triage.MATCHING_IS_ENOUGH
    assert store.get("CVE-2026-0001").triage is Triage.MATCHING_IS_ENOUGH
    assert len(add_model.sent) == 2


def test_a_change_the_model_is_not_shown_keeps_the_classification(add_model, store):
    """A new fixed version changes matching, which is done by code, and not the sorting."""
    classifier = Classifier(add_model("a", answer("check_needed")), store)
    first = asyncio.run(classifier.classify(NGINX))
    fixed = replace(NGINX, ranges=(AffectedRange("0", "1.26.3-1"),))
    assert asyncio.run(classifier.classify(fixed)) == first
    assert len(add_model.sent) == 1


@pytest.mark.parametrize(
    "reply",
    [answer("safe"), AIMessage("It is fine"), AIMessage("", tool_calls=[])],
    ids=["unknown choice", "plain text", "no answer"],
)
def test_an_answer_outside_the_choices_is_a_failure(add_model, store, reply):
    """A missing answer never counts as 'no further check', and it is not kept."""
    with pytest.raises(ModelFailureError) as failure:
        asyncio.run(Classifier(add_model("a", reply), store).classify(NGINX))
    assert failure.value.kind is FailureKind.ERROR
    store.save.assert_not_called()


def test_a_refusal_is_reported(add_model, store):
    with pytest.raises(ModelFailureError) as failure:
        asyncio.run(Classifier(add_model("a", REFUSAL), store).classify(NGINX))
    assert (failure.value.kind, failure.value.reason) == (FailureKind.REFUSAL, "policy")
    store.save.assert_not_called()


def test_a_failed_model_is_not_replaced_or_asked_again(add_model, store):
    """The second provider is configured but receives nothing (MDL-04)."""
    add_model("b", answer("matching_is_enough"))
    with pytest.raises(ModelFailureError) as failure:
        asyncio.run(Classifier(add_model("a", TimeoutError("slow")), store).classify(NGINX))
    assert failure.value.kind is FailureKind.ERROR
    assert len(add_model.sent) <= 1


def test_one_failure_does_not_stop_the_rest_of_an_event(add_model, store):
    event = Event(EventKind.SCHEDULED_COLLECTION, (NGINX, OPENSSL, CURL))
    model = add_model("a", answer("check_needed"), REFUSAL, answer("no_further_check"))
    sorted_event = asyncio.run(Classifier(model, store).classify_event(event))
    assert [c.advisory_id for c in sorted_event.classifications] == [
        "CVE-2026-0001",
        "CVE-2026-0003",
    ]
    assert sorted_event.unclassified == (
        Unclassified("CVE-2026-0002", FailureKind.REFUSAL, "policy"),
    )


def test_an_unclassified_vulnerability_is_asked_again_next_time(add_model, store):
    classifier = Classifier(add_model("a", REFUSAL, answer("matching_is_enough")), store)
    event = Event(EventKind.SCHEDULED_COLLECTION, (OPENSSL,))
    assert asyncio.run(classifier.classify_event(event)).classifications == ()
    [found] = asyncio.run(classifier.classify_event(event)).classifications
    assert found.triage is Triage.MATCHING_IS_ENOUGH


@pytest.mark.skip(reason="AGT-04: to do")
def test_no_further_check_keeps_the_findings():
    """A vulnerability sorted as 'no further check' stays in the report and the alert."""
    raise NotImplementedError
