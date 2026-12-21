"""#32: classifying the vulnerabilities of one event (AGT-05 step 3)."""

import asyncio
from datetime import UTC, datetime
from unittest.mock import create_autospec

from langchain_core.messages import AIMessage
from langchain_core.messages.tool import tool_call

from agent.advisories import NVD, Advisory, AdvisoryStore, AffectedRange
from agent.assistant import (
    AttemptHistory,
    ClassificationAnswer,
    ClassificationAttempt,
    ClassificationDecision,
    ClassificationRequest,
    ClassificationRound,
    ClassificationStore,
    ClassifiedEvent,
    Classifier,
    Redactor,
    RoundStop,
    TaskAgent,
    Triage,
    classification_message,
)
from agent.assistant.task_agent import ANSWER_TOOL
from agent.results import Finding, FixStatus, ServerReport
from agent.scan import AdvisoryEvent, AdvisoryEventKind, AffectedPackage
from agent.servers import ServerStore
from agent.users import UserStore

NEW = Advisory("CVE-2026-1", "Debian:12", "openssl", summary="Heap overflow in the TLS parser")
NEWER = Advisory("CVE-2026-2", "Debian:12", "nginx", summary="Only with the mp4 module")
KEV = Advisory("CVE-2020-1", "Debian:12", "bash", summary="Command injection")
OLD = Advisory("CVE-2020-2", "Debian:12", "curl", summary="Old and not in KEV")
MAL = Advisory("MAL-2026-1", "npm", "evil", summary="Steals tokens", malicious=True)
KIND = AdvisoryEventKind.ADVISORIES_CHANGED


class History(AttemptHistory):
    def __init__(self, *attempts):
        self.added = list(attempts)

    def attempts(self, advisory_id, fingerprint):
        return [
            a for a in self.added if (a.advisory_id, a.fingerprint) == (advisory_id, fingerprint)
        ]

    def add(self, attempt):
        self.added.append(attempt)


def answer(triage="check_needed"):
    args = {"triage": triage, "reason": "Depends on a module"}
    return AIMessage("", tool_calls=[tool_call(name=ANSWER_TOOL, args=args, id="1")])


def answered(advisory, triage=Triage.CHECK_NEEDED):
    request = ClassificationRequest.about(advisory)
    reply = ClassificationAnswer(triage=triage, reason="Earlier")
    return ClassificationAttempt.answered(request.advisory_id, request.fingerprint, reply)


def classify(spec, history, event, **limits):
    servers = create_autospec(ServerStore, instance=True)
    servers.all.return_value = []
    asking = TaskAgent(spec, [], Redactor(servers))
    classifier = Classifier(ClassificationRound(asking, history, **limits))
    return asyncio.run(classifier.classify(event))


def event(*new, kev=(), malicious=()):
    return AdvisoryEvent(KIND, new, kev, malicious, ("web1",))


async def _each(records):
    for record in records:
        yield record


def stored(tmp_path, *records):
    """The vulnerability data the findings were matched against."""
    store = AdvisoryStore(tmp_path / "advisories.db")
    for release in sorted({record.ecosystem for record in records}):
        kept = [record for record in records if record.ecosystem == release]
        asyncio.run(store.merge(release, _each(kept), datetime.now(UTC)))
    return store


def sent_text(add_model):
    return "\n".join(message.content for messages in add_model.sent for message in messages)


def test_nothing_about_the_servers_reaches_the_model(add_model, tmp_path):
    """AGT-05 and SEC-04: no server name, address, version or file location is sent."""
    findings = (
        Finding(
            "prod-db-7",
            "CVE-2026-1",
            "Debian:12",
            "openssl",
            "3.0.11-1~deb12u2",
            FixStatus.AVAILABLE,
            "3.0.13-1~deb12u1",
            "/srv/app/vendor/openssl",
        ),
    )
    made = AdvisoryEvent.from_reports(
        KIND,
        [ServerReport("prod-db-7", findings)],
        stored(tmp_path, NEW),
        is_new=lambda advisory: True,
        in_kev=lambda advisory: False,
    )
    assert made.affected == (
        AffectedPackage(
            "CVE-2026-1",
            "prod-db-7",
            "Debian:12",
            "openssl",
            "3.0.11-1~deb12u2",
            "/srv/app/vendor/openssl",
        ),
    ), "the event holds them, for the record and the result message"
    classify(add_model("a", answer()), History(), made)
    sent = sent_text(add_model)
    assert "Heap overflow in the TLS parser" in sent
    for private in ("prod-db-7", "3.0.11", "3.0.13", "/srv/app"):
        assert private not in sent


def test_nothing_about_the_servers_reaches_the_model_from_nvd(add_model, tmp_path, nvd_store):
    """#108, SEC-04: of an NVD finding, the model gets the CVE, NVD's description and the
    package's name, but no server name, version or CPE range."""
    nvd = nvd_store(("CVE-2026-50", "2026-12-01T00:00:00.000", "Overflow in mp4."))
    found = Finding(
        "prod-web-3", "CVE-2026-50", NVD, "nginx", "1.24.0-1~bookworm", FixStatus.UPSTREAM, "1.24.1"
    )
    made = AdvisoryEvent.from_reports(
        KIND,
        [ServerReport("prod-web-3", (found,))],
        stored(tmp_path),
        is_new=lambda advisory: True,
        in_kev=lambda advisory: False,
        nvd=nvd,
    )
    assert ids_of(made.new) == ["CVE-2026-50"]
    classify(add_model("a", answer()), History(), made)
    sent = sent_text(add_model)
    assert "Overflow in mp4." in sent
    assert '\\"package\\": \\"nginx\\"' in sent or '"package": "nginx"' in sent
    for private in ("prod-web-3", "1.24.0", "1.24.1", "cpe:2.3"):
        assert private not in sent


def ids_of(advisories):
    return [advisory.id for advisory in advisories]


def test_only_the_answer_tool_is_offered(add_model):
    """AGT-05: an instruction in a summary can only pick one of the three answers."""
    classify(add_model("a", answer(), answer()), History(), event(NEW, NEWER))
    assert add_model.tools == [[ANSWER_TOOL], [ANSWER_TOOL]]


def test_each_vulnerability_is_asked_and_answered(add_model):
    spec = add_model("a", answer("check_needed"), answer("no_further_check"))
    history = History()
    result = classify(spec, history, event(NEW, NEWER))
    assert result.answered(Triage.CHECK_NEEDED) == ("CVE-2026-1",)
    assert result.answered(Triage.NO_FURTHER_CHECK) == ("CVE-2026-2",)
    assert history.added == list(result.result.classified)


def test_an_answered_vulnerability_is_not_asked_again(add_model):
    """AGT-05: one already handled is not asked again while its question is the same."""
    earlier = answered(NEW, Triage.NO_FURTHER_CHECK)
    result = classify(add_model("a", answer()), History(earlier), event(NEW, NEWER))
    assert len(add_model.sent) == 1
    assert "CVE-2026-2" in add_model.sent[0][1].content
    assert result.earlier == (earlier,)
    assert result.answered(Triage.NO_FURTHER_CHECK) == ("CVE-2026-1",)
    assert result.answered(Triage.CHECK_NEEDED) == ("CVE-2026-2",)


def test_a_changed_summary_is_asked_again(add_model):
    earlier = answered(NEW)
    changed = Advisory(NEW.id, NEW.ecosystem, NEW.package, summary="Heap overflow, now in QUIC")
    result = classify(add_model("a", answer()), History(earlier), event(changed))
    assert len(add_model.sent) == 1
    assert result.earlier == ()


def test_a_change_only_to_the_affected_versions_is_not_asked_again(add_model):
    earlier = answered(NEW)
    fixed = Advisory(
        NEW.id, NEW.ecosystem, NEW.package, (AffectedRange("0", "3.0.14"),), summary=NEW.summary
    )
    result = classify(add_model("a"), History(earlier), event(fixed))
    assert add_model.sent == []
    assert result.earlier == (earlier,)


def test_a_vulnerability_that_failed_before_is_asked_again(add_model):
    request = ClassificationRequest.about(NEW)
    failed = ClassificationAttempt.refused(request.advisory_id, request.fingerprint, "cyber")
    result = classify(add_model("a", answer()), History(failed), event(NEW))
    assert len(add_model.sent) == 1
    assert result.answered(Triage.CHECK_NEEDED) == ("CVE-2026-1",)


def test_the_latest_answer_counts(add_model):
    first, second = answered(NEW, Triage.CHECK_NEEDED), answered(NEW, Triage.NO_FURTHER_CHECK)
    result = classify(add_model("a"), History(first, second), event(NEW))
    assert result.earlier == (second,)


def test_malicious_records_are_answered_by_code(add_model):
    """12/16 decision on #49: never sent, always "matching is enough"."""
    result = classify(add_model("a", answer()), History(), event(NEW, malicious=(MAL,)))
    assert "MAL-2026-1" not in sent_text(add_model)
    assert result.answered(Triage.MATCHING_IS_ENOUGH) == ("MAL-2026-1",)
    assert result.answered(Triage.CHECK_NEEDED) == ("CVE-2026-1",)
    assert result.by_code == ("MAL-2026-1",)


def test_old_vulnerabilities_outside_kev_are_never_asked(add_model, tmp_path):
    made = AdvisoryEvent.from_reports(
        KIND,
        [ServerReport("web1", tuple(_finding(advisory) for advisory in (NEW, KEV, OLD)))],
        stored(tmp_path, NEW, KEV, OLD),
        is_new=lambda advisory: advisory.id == NEW.id,
        in_kev=lambda advisory: advisory.id == KEV.id,
    )
    classify(add_model("a", answer(), answer()), History(), made)
    asked = [messages[1].content for messages in add_model.sent]
    assert ["CVE-2026-1" in text for text in asked] == [True, False]
    assert "CVE-2020-1" in asked[1]
    assert "CVE-2020-2" not in sent_text(add_model)


def test_the_limit_leaves_the_ones_in_kev_for_later(add_model):
    """12/16 decision on #49: new ones before those in KEV, and no more than the limit."""
    result = classify(add_model("a", answer()), History(), event(NEW, kev=(KEV,)), max_asked=1)
    assert len(add_model.sent) == 1
    assert "CVE-2026-1" in add_model.sent[0][1].content
    assert result.result.not_asked == ("CVE-2020-1",)
    assert result.result.stopped is RoundStop.LIMIT


def test_a_new_one_that_failed_with_an_error_is_still_asked_before_kev(add_model):
    """The round puts errors last only within new ones or within those in KEV."""
    request = ClassificationRequest.about(NEW)
    failed = ClassificationAttempt.failed(request.advisory_id, request.fingerprint, "TimeoutError")
    result = classify(
        add_model("a", answer()), History(failed), event(NEW, kev=(KEV,)), max_asked=1
    )
    assert "CVE-2026-1" in add_model.sent[0][1].content
    assert result.result.not_asked == ("CVE-2020-1",)


def test_an_answer_is_not_asked_again_after_a_later_failure(add_model):
    """The latest answer with the same question stands, whatever came after it."""
    earlier = answered(NEW)
    invalid = ClassificationAttempt.invalid(earlier.advisory_id, earlier.fingerprint, "?")
    result = classify(add_model("a"), History(earlier, invalid), event(NEW))
    assert add_model.sent == []
    assert result.earlier == (earlier,)


def test_the_limit_counts_only_those_asked(add_model):
    """An earlier answer and a MAL- record do not use up the limit."""
    earlier = answered(NEW)
    result = classify(
        add_model("a", answer()),
        History(earlier),
        event(NEW, kev=(KEV,), malicious=(MAL,)),
        max_asked=1,
    )
    assert result.result.not_asked == ()
    assert len(add_model.sent) == 1


def test_without_a_model_code_answers_the_rest_and_earlier_answers_still_count():
    """2026-12-20: without a model the vulnerabilities on the servers are still classified."""
    earlier = answered(NEW)
    result = classify(None, History(earlier), event(NEW, kev=(KEV,), malicious=(MAL,)))
    assert result.answered(Triage.MATCHING_IS_ENOUGH) == ("MAL-2026-1", "CVE-2020-1")
    assert result.without_model == ("CVE-2020-1",)
    assert result.answered(Triage.CHECK_NEEDED) == ("CVE-2026-1",)
    assert result.result.not_asked == ()
    assert result.result.stopped is RoundStop.NO_MODEL
    assert result.for_check_writing() == (NEW,)


def test_without_a_model_one_that_failed_before_is_answered_by_code_too():
    """An earlier failure leaves it unclassified, so code answers it like one never asked."""
    request = ClassificationRequest.about(NEW)
    refused = ClassificationAttempt.refused(NEW.id, request.fingerprint, "cyber")
    result = classify(None, History(refused), event(NEW))
    assert result.without_model == ("CVE-2026-1",)
    assert result.result.unclassified == ()


def test_without_a_model_one_that_needs_a_person_still_does():
    request = ClassificationRequest.about(NEW)
    refusals = [ClassificationAttempt.refused(NEW.id, request.fingerprint, "cyber")] * 3
    result = classify(None, History(*refusals), event(NEW, kev=(KEV,)))
    assert [failed.attempt.advisory_id for failed in result.result.needs_person] == [NEW.id]
    assert result.without_model == ("CVE-2020-1",)


def test_without_a_model_the_limit_does_not_leave_any_for_later():
    result = classify(None, History(), event(NEW, NEWER, kev=(KEV,)), max_asked=1)
    assert result.without_model == ("CVE-2026-1", "CVE-2026-2", "CVE-2020-1")
    assert result.result.not_asked == ()


def test_the_answers_of_code_without_a_model_are_not_kept(add_model, database, empty_database):
    """2026-12-20: once a model is set it is asked about what code answered without one."""
    store = ClassificationStore(database)
    without = classify(None, store, event(NEW))
    assert without.answered(Triage.MATCHING_IS_ENOUGH) == ("CVE-2026-1",)
    request = ClassificationRequest.about(NEW)
    assert store.attempts(request.advisory_id, request.fingerprint) == []
    with_model = classify(add_model("a", answer()), store, event(NEW))
    assert len(add_model.sent) == 1
    assert with_model.answered(Triage.CHECK_NEEDED) == ("CVE-2026-1",)
    assert with_model.without_model == ()


def test_an_empty_event_asks_nothing(add_model):
    result = classify(add_model("a"), History(), event())
    assert result == ClassifiedEvent(event())
    assert add_model.sent == []


def test_an_answer_is_kept_in_the_database_and_not_asked_again(add_model, database, empty_database):
    """#65: across runs the history in the database decides what is asked."""
    store = ClassificationStore(database)
    admin = UserStore(database).create_admin("admin")
    spec = add_model("a", answer(), answer("no_further_check"))
    first = classify(spec, store, event(NEW))
    second = classify(spec, store, event(NEW))
    assert len(add_model.sent) == 1
    assert second.earlier == first.result.classified
    store.ask_again(NEW.id, admin.id)
    third = classify(spec, store, event(NEW))
    assert len(add_model.sent) == 2
    assert third.answered(Triage.NO_FURTHER_CHECK) == ("CVE-2026-1",)


def test_a_record_that_could_not_be_sent_does_not_stop_the_event(
    add_model, database, empty_database, tmp_path
):
    """The vulnerability data gives back a lone surrogate or NUL from OSV (Crasnec, #111)."""
    record = Advisory("GHSA-\x00x", "PyPI", "pkg", aliases=("CVE-\udc00",), summary="bad \ud800")
    [kept] = stored(tmp_path, record).find("PyPI", "pkg")
    assert (kept.id, kept.aliases, kept.summary) == (record.id, record.aliases, record.summary)
    store = ClassificationStore(database)
    spec = add_model("a", answer(), answer())
    result = classify(spec, store, event(kept, NEW))
    assert result.answered(Triage.CHECK_NEEDED) == ("GHSA-\ufffdx", NEW.id)
    classify(spec, store, event(kept, NEW))
    assert len(add_model.sent) == 2, "both answers were saved and found again"


def test_records_that_share_an_id_once_cleaned_are_asked_once(add_model):
    """A round asks a vulnerability once, so the event must not give it twice."""
    with_nul = Advisory("GHSA-\x00x", "PyPI", "pkg", summary="one")
    replaced = Advisory("GHSA-\ufffdx", "PyPI", "pkg", summary="two")
    result = classify(add_model("a", answer(), answer()), History(), event(with_nul, replaced, NEW))
    assert result.answered(Triage.CHECK_NEEDED) == ("GHSA-\ufffdx", NEW.id)
    assert len(add_model.sent) == 2


def _finding(advisory):
    return Finding(
        "web1", advisory.id, advisory.ecosystem, advisory.package, "1.0", FixStatus.AVAILABLE
    )


def test_only_check_needed_goes_to_check_writing(add_model):
    """#67: not another answer, a failure or a MAL- record. Only the record goes (AGT-05 step 4)."""
    spec = add_model(
        "a",
        answer("check_needed"),
        answer("no_further_check"),
        AIMessage("I am not sure"),
        answer("matching_is_enough"),
    )
    result = classify(spec, History(), event(NEW, NEWER, OLD, kev=(KEV,), malicious=(MAL,)))
    assert [attempt.advisory_id for attempt in result.result.classified] == [
        NEW.id,
        NEWER.id,
        KEV.id,
    ]
    assert [failed.attempt.advisory_id for failed in result.result.unclassified] == [OLD.id]
    assert result.for_check_writing() == (NEW,)


def test_an_earlier_check_needed_answer_goes_to_check_writing(add_model):
    """It is not asked again, but still goes, new ones first (proposal: #33 decides whether it
    leaves out the ones it already wrote)."""
    result = classify(
        add_model("a", answer("check_needed")),
        History(answered(KEV, Triage.CHECK_NEEDED)),
        event(NEW, kev=(KEV,)),
    )
    assert len(add_model.sent) == 1
    assert result.for_check_writing() == (NEW, KEV)


def test_check_writing_gets_only_public_data(add_model, tmp_path):
    """The records as the vulnerability data has them. No server, version, location or reason
    the model wrote (AGT-05, SEC-04, SEC-06)."""
    findings = (
        Finding(
            "prod-db-7",
            NEW.id,
            NEW.ecosystem,
            NEW.package,
            "3.0.11-1~deb12u2",
            FixStatus.AVAILABLE,
            location="/srv/app/vendor/openssl",
        ),
    )
    made = AdvisoryEvent.from_reports(
        KIND,
        [ServerReport("prod-db-7", findings)],
        stored(tmp_path, NEW),
        is_new=lambda advisory: True,
        in_kev=lambda advisory: False,
    )
    result = classify(add_model("a", answer()), History(), made)
    [record] = result.for_check_writing()
    assert record is made.new[0]
    assert isinstance(record, Advisory)
    for private in ("prod-db-7", "3.0.11", "/srv/app", "Depends on a module"):
        assert private not in repr(result.for_check_writing())


def test_check_writing_finds_a_record_whose_id_was_cleaned(add_model):
    """The history keeps the ID with NUL replaced; the record goes as the data has it, once."""
    with_nul = Advisory("GHSA-\x00x", "PyPI", "pkg", summary="one")
    replaced = Advisory("GHSA-\ufffdx", "PyPI", "pkg", summary="two")
    result = classify(add_model("a", answer()), History(), event(with_nul, replaced))
    assert result.answered(Triage.CHECK_NEEDED) == ("GHSA-\ufffdx",)
    assert result.for_check_writing() == (with_nul,)


DECIDED_AT = datetime(2026, 12, 17, 9, 0, tzinfo=UTC)


class Decided(History):
    """A history with answers an administrator set."""

    def __init__(self, *attempts, decisions=()):
        super().__init__(*attempts)
        self.decisions = {decision.advisory_id: decision for decision in decisions}

    def decision(self, advisory_id):
        return self.decisions.get(advisory_id)


def decided(advisory, triage=Triage.CHECK_NEEDED, data_fingerprint=None):
    return ClassificationDecision(advisory.id, triage, 1, "admin", DECIDED_AT, data_fingerprint)


def test_an_administrators_answer_is_not_asked(add_model):
    """#65: a vulnerability an administrator answered never reaches the model."""
    decision = decided(NEW, Triage.NO_FURTHER_CHECK)
    result = classify(add_model("a", answer()), Decided(decisions=[decision]), event(NEW, NEWER))
    assert len(add_model.sent) == 1
    assert "CVE-2026-1" not in sent_text(add_model)
    assert result.decided == (decision,)
    assert result.answered(Triage.NO_FURTHER_CHECK) == ("CVE-2026-1",)
    assert result.answered(Triage.CHECK_NEEDED) == ("CVE-2026-2",)


def test_an_administrators_answer_replaces_the_models_answer(add_model):
    """#65: the model's earlier answer with the same question does not count once decided."""
    history = Decided(
        answered(NEW, Triage.CHECK_NEEDED), decisions=[decided(NEW, "no_further_check")]
    )
    result = classify(add_model("a"), history, event(NEW))
    assert add_model.sent == []
    assert result.earlier == ()
    assert result.answered(Triage.CHECK_NEEDED) == ()
    assert result.answered(Triage.NO_FURTHER_CHECK) == ("CVE-2026-1",)


def test_a_decision_settles_a_vulnerability_that_needs_a_person(add_model):
    """#66: one that failed too often is not counted or listed once an administrator answered."""
    request = ClassificationRequest.about(NEW)
    refusals = [ClassificationAttempt.refused(NEW.id, request.fingerprint, "cyber")] * 3
    assert classify(add_model("a"), History(*refusals), event(NEW)).result.needs_person
    result = classify(add_model("a"), Decided(*refusals, decisions=[decided(NEW)]), event(NEW))
    assert add_model.sent == []
    assert result.result.needs_person == ()
    assert result.answered(Triage.CHECK_NEEDED) == ("CVE-2026-1",)


def test_without_a_model_a_decision_still_counts():
    result = classify(None, Decided(decisions=[decided(NEW)]), event(NEW, kev=(KEV,)))
    assert result.answered(Triage.CHECK_NEEDED) == ("CVE-2026-1",)
    assert result.for_check_writing() == (NEW,)
    assert result.without_model == ("CVE-2020-1",)
    assert result.result.stopped is RoundStop.NO_MODEL


def test_a_decision_does_not_use_up_the_limit(add_model):
    result = classify(
        add_model("a", answer()),
        Decided(decisions=[decided(NEW)]),
        event(NEW, kev=(KEV,)),
        max_asked=1,
    )
    assert "CVE-2020-1" in sent_text(add_model)
    assert result.result.not_asked == ()


def test_code_answers_a_malicious_record_an_administrator_decided(add_model):
    """AGT-05 and the 12/16 decision 9 on #49: MAL- records are not classified and stay
    "matching is enough". Whether an administrator's answer should count for them is not
    decided, so it does not: the record neither reaches a model nor goes to check writing."""
    malicious = (MAL, Advisory("MAL-2026-2", "npm", "worse", malicious=True))
    history = Decided(decisions=[decided(MAL, Triage.CHECK_NEEDED), decided(NEW)])
    result = classify(add_model("a"), history, event(NEW, malicious=malicious))
    assert add_model.sent == []
    assert result.by_code == ("MAL-2026-1", "MAL-2026-2")
    assert [decision.advisory_id for decision in result.decided] == ["CVE-2026-1"]
    assert result.answered(Triage.MATCHING_IS_ENOUGH) == ("MAL-2026-1", "MAL-2026-2")
    assert result.answered(Triage.CHECK_NEEDED) == ("CVE-2026-1",)
    assert result.for_check_writing() == (NEW,)


def test_an_administrators_answer_stays_when_the_summary_changes(
    add_model, database, empty_database
):
    """#65: an answer an administrator set stays when the model would classify again. A changed
    summary would ask again (test_a_changed_summary_is_asked_again), but not this one."""
    store = ClassificationStore(database)
    admin = UserStore(database).create_admin("admin")
    spec = add_model("a", answer("no_further_check"), answer("no_further_check"))
    first = classify(spec, store, event(NEW))
    assert first.answered(Triage.NO_FURTHER_CHECK) == ("CVE-2026-1",)
    store.decide(NEW.id, Triage.CHECK_NEEDED, actor=admin.id)
    changed = Advisory(NEW.id, NEW.ecosystem, NEW.package, summary="Heap overflow, now in QUIC")
    for again in (event(changed), event(NEW)):
        result = classify(spec, store, again)
        assert len(add_model.sent) == 1, "the model was not asked again"
        assert result.answered(Triage.CHECK_NEEDED) == ("CVE-2026-1",)
        assert result.answered(Triage.NO_FURTHER_CHECK) == ()
        assert [(d.advisory_id, d.actor) for d in result.decided] == [("CVE-2026-1", "admin")]
    assert store.attempts(NEW.id, ClassificationRequest.about(changed).fingerprint) == []


def test_asking_again_after_a_decision_asks_the_model(add_model, database, empty_database):
    """Proposal, after the 12/16 decision on #90: asking again withdraws the decision too."""
    store = ClassificationStore(database)
    admin = UserStore(database).create_admin("admin")
    store.decide(NEW.id, Triage.CHECK_NEEDED, actor=admin.id)
    spec = add_model("a", answer("no_further_check"))
    assert classify(spec, store, event(NEW)).decided != ()
    store.ask_again(NEW.id, admin.id)
    result = classify(spec, store, event(NEW))
    assert len(add_model.sent) == 1
    assert result.decided == ()
    assert result.answered(Triage.NO_FURTHER_CHECK) == ("CVE-2026-1",)


def test_an_answer_changed_to_check_needed_goes_to_check_writing(
    add_model, database, empty_database
):
    """#64: an administrator changes "no further check needed" to "check needed", and the
    vulnerability goes to check writing (AGT-05 step 4), over the history in the database."""
    store = ClassificationStore(database)
    admin = UserStore(database).create_admin("admin")
    spec = add_model("a", answer("no_further_check"), answer("matching_is_enough"))
    first = classify(spec, store, event(NEW, NEWER))
    assert first.answered(Triage.NO_FURTHER_CHECK) == ("CVE-2026-1",)
    assert first.for_check_writing() == ()
    store.decide(NEW.id, Triage.CHECK_NEEDED, actor=admin.id)
    second = classify(spec, store, event(NEW, NEWER))
    assert len(add_model.sent) == 2, "neither is asked again"
    assert second.for_check_writing() == (NEW,)
    assert second.answered(Triage.MATCHING_IS_ENOUGH) == ("CVE-2026-2",)


def test_the_administrators_note_does_not_go_to_check_writing(add_model, database, empty_database):
    """#67 design: the note can name a server or an address, so it goes neither to check
    writing nor into the result message. The history keeps it."""
    store = ClassificationStore(database)
    admin = UserStore(database).create_admin("admin")
    note = "Only on db1.internal (10.0.0.5), see ticket 42"
    store.decide(NEW.id, Triage.CHECK_NEEDED, actor=admin.id, note=note)
    result = classify(add_model("a"), store, event(NEW))
    assert result.for_check_writing() == (NEW,)
    for shown in (repr(result), repr(result.for_check_writing()), classification_message(result)):
        for written in ("db1.internal", "10.0.0.5", "ticket 42"):
            assert written not in shown
    with database.transaction() as connection:
        assert connection.execute("SELECT note FROM classification_decisions").fetchone() == (note,)


def test_an_administrators_answer_on_changed_data_is_marked(add_model):
    """classification-admin-api.md: the result message tells when the data the answer was set
    on has changed, without asking again (2026-12-20)."""
    kept = ClassificationRequest.about(NEW).data_fingerprint
    changed = Advisory(NEW.id, NEW.ecosystem, NEW.package, summary="Heap overflow, now in QUIC")
    history = Decided(decisions=[decided(NEW, data_fingerprint=kept), decided(NEWER)])
    same = classify(add_model("a"), history, event(NEW, NEWER))
    assert same.data_changed == ()
    later = classify(add_model("b"), history, event(changed, NEWER))
    assert later.data_changed == ("CVE-2026-1",), "none is kept for the other: not marked"
    assert later.answered(Triage.CHECK_NEEDED) == ("CVE-2026-1", "CVE-2026-2")
    assert add_model.sent == []
    assert "CVE-2026-1 (bash" not in classification_message(later)
