"""#65: the classification history in the database. Every attempt is only added."""

import asyncio
import json
from unittest.mock import create_autospec

import psycopg
import pytest
from langchain_core.messages import AIMessage
from langchain_core.messages.tool import tool_call

from agent.assistant import (
    AttemptHistory,
    ClassificationAnswer,
    ClassificationAttempt,
    ClassificationDecision,
    ClassificationRequest,
    ClassificationRound,
    ClassificationStore,
    Redactor,
    TaskAgent,
    Triage,
)
from agent.assistant.classification_attempt import RETURNED_TEXT_LIMIT
from agent.assistant.task_agent import ANSWER_TOOL
from agent.servers import ServerStore
from agent.users import Role, UserStore

F1, F2 = "1" * 64, "2" * 64

ATTEMPTS = (
    ClassificationAttempt.answered(
        "GHSA-1", F1, ClassificationAnswer(triage=Triage.CHECK_NEEDED, reason="With mod_proxy")
    ),
    ClassificationAttempt.answered(
        "GHSA-1", F1, ClassificationAnswer(triage=Triage.NO_FURTHER_CHECK)
    ),
    ClassificationAttempt.invalid("GHSA-1", F1, "<b>maybe</b>"),
    ClassificationAttempt.refused("GHSA-1", F1, "cyber"),
    ClassificationAttempt.failed("GHSA-1", F1, "TimeoutError"),
    ClassificationAttempt.failed(
        "GHSA-1", F1, "AnthropicContextOverflowError", caused_by_request=True
    ),
)


@pytest.fixture
def store(database, empty_database):
    return ClassificationStore(database)


@pytest.fixture
def admin(database, store):
    return UserStore(database).create_admin("admin")


def round_of(spec, store):
    servers = create_autospec(ServerStore, instance=True)
    servers.all.return_value = []
    return ClassificationRound(TaskAgent(spec, [], Redactor(servers)), store)


def test_every_kind_comes_back_as_it_was_added(store):
    for attempt in ATTEMPTS:
        store.add(attempt)
    assert store.attempts("GHSA-1", F1) == list(ATTEMPTS)


def test_a_long_invalid_reply_fits(store):
    attempt = ClassificationAttempt.invalid("GHSA-1", F1, "x" * (RETURNED_TEXT_LIMIT + 5))
    store.add(attempt)
    assert store.attempts("GHSA-1", F1) == [attempt]


def test_only_the_same_vulnerability_and_fingerprint_are_given(store):
    store.add(ClassificationAttempt.refused("GHSA-1", F1, "cyber"))
    store.add(ClassificationAttempt.refused("GHSA-1", F2, "cyber"))
    store.add(ClassificationAttempt.refused("GHSA-2", F1, "cyber"))
    assert store.attempts("GHSA-1", F1) == [ClassificationAttempt.refused("GHSA-1", F1, "cyber")]
    assert store.attempts("GHSA-3", F1) == []


def test_asking_again_hides_the_earlier_attempts_of_that_vulnerability(store, admin):
    """12/16 decision on #90: the history gives only the attempts after it, for any fingerprint."""
    for fingerprint in (F1, F2):
        store.add(ClassificationAttempt.refused("GHSA-1", fingerprint, "cyber"))
    store.add(ClassificationAttempt.refused("GHSA-2", F1, "cyber"))
    store.ask_again("GHSA-1", admin.id)
    assert store.attempts("GHSA-1", F1) == []
    assert store.attempts("GHSA-1", F2) == []
    assert store.attempts("GHSA-2", F1) != [], "others keep theirs"
    later = ClassificationAttempt.failed("GHSA-1", F1, "TimeoutError")
    store.add(later)
    assert store.attempts("GHSA-1", F1) == [later]


def test_the_latest_request_to_ask_again_counts(store, admin):
    store.ask_again("GHSA-1", admin.id)
    for _ in range(3):
        store.add(ClassificationAttempt.refused("GHSA-1", F1, "cyber"))
    store.ask_again("GHSA-1", admin.id)
    assert store.attempts("GHSA-1", F1) == []
    later = ClassificationAttempt.invalid("GHSA-1", F1, "?")
    store.add(later)
    assert store.attempts("GHSA-1", F1) == [later]


def test_text_the_model_wrote_is_always_saved(store):
    """NUL and lone surrogates, which PostgreSQL cannot keep, come back as U+FFFD."""
    written = "a\x00b\ud800c"
    attempts = [
        ClassificationAttempt.answered(
            "GHSA-1", F1, ClassificationAnswer(triage=Triage.CHECK_NEEDED, reason=written)
        ),
        ClassificationAttempt.invalid("GHSA-1", F1, written),
        ClassificationAttempt.refused("GHSA-1", F1, written),
    ]
    for attempt in attempts:
        store.add(attempt)
    kept = store.attempts("GHSA-1", F1)
    assert kept == attempts
    assert kept[0].answer.reason == kept[1].returned_text == "a\ufffdb\ufffdc"


def test_asking_again_keeps_who_asked(store, database, admin):
    store.ask_again("GHSA-1", admin.id)
    with database.transaction() as connection:
        rows = connection.execute(
            "SELECT advisory_id, actor_id FROM classification_reasks"
        ).fetchall()
    assert rows == [("GHSA-1", admin.id)]


def test_asking_again_needs_a_known_user(store):
    """Like deciding, only an approved administrator may (12/18 decision 15, 2026-12-20)."""
    with pytest.raises(PermissionError):
        store.ask_again("GHSA-1", 999)


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE classification_attempts SET kind = 'answer'",
        "DELETE FROM classification_attempts",
        "UPDATE classification_reasks SET advisory_id = 'x'",
        "DELETE FROM classification_reasks",
    ],
)
def test_app_cannot_change_or_delete_the_history(store, database, admin, statement):
    store.add(ClassificationAttempt.refused("GHSA-1", F1, "cyber"))
    store.ask_again("GHSA-1", admin.id)
    with pytest.raises(psycopg.errors.InsufficientPrivilege), database.transaction() as c:
        c.execute(statement)


@pytest.mark.parametrize(
    "values",
    [
        # An answer without a triage, and a triage on another kind.
        ("answer", None, None, None, None, None),
        ("refusal", "check_needed", None, "cyber", None, None),
        # A reason only goes with an answer.
        ("error", None, "why", None, "TimeoutError", None),
        # Each kind keeps its own column.
        ("invalid", None, None, None, None, None),
        ("refusal", None, None, None, None, None),
        ("error", None, None, None, None, None),
        ("invalid", None, "x" * (RETURNED_TEXT_LIMIT + 1), None, None, "returned"),
        ("answer", "check_needed", "x", None, None, "returned"),
        ("invalid", None, "x", "cyber", None, "returned"),
        ("refusal", None, None, "cyber", "TimeoutError", None),
        ("error", None, None, "cyber", "TimeoutError", None),
        # Only the three answers.
        ("answer", "probably_fine", None, None, None, None),
        ("other", None, None, None, None, None),
    ],
)
def test_the_table_takes_no_mixed_up_attempt(database, empty_database, values):
    kind, triage, reason, refusal, error, column = values
    returned = reason if column == "returned" else None
    reason = None if column == "returned" else reason
    with pytest.raises(psycopg.errors.CheckViolation), database.transaction() as c:
        c.execute(
            "INSERT INTO classification_attempts"
            " (advisory_id, fingerprint, kind, triage, reason, returned_text, refusal_reason,"
            " error_type) VALUES ('GHSA-1', %s, %s, %s, %s, %s, %s, %s)",
            (F1, kind, triage, reason, returned, refusal, error),
        )


def test_only_an_error_is_caused_by_the_request(database, empty_database):
    with pytest.raises(psycopg.errors.CheckViolation), database.transaction() as c:
        c.execute(
            "INSERT INTO classification_attempts"
            " (advisory_id, fingerprint, kind, refusal_reason, caused_by_request)"
            " VALUES ('GHSA-1', %s, 'refusal', 'cyber', true)",
            (F1,),
        )


def test_the_fingerprint_must_be_a_sha256(database, empty_database):
    with pytest.raises(psycopg.errors.CheckViolation), database.transaction() as c:
        c.execute(
            "INSERT INTO classification_attempts (advisory_id, fingerprint, kind, error_type)"
            " VALUES ('GHSA-1', 'f1', 'error', 'TimeoutError')"
        )


def request(advisory_id):
    data = json.dumps({"id": advisory_id, "summary": "Heap overflow"})
    return ClassificationRequest(advisory_id, F1, data)


def refusal():
    return AIMessage(
        "",
        response_metadata={
            "model_provider": "anthropic",
            "finish_reason": "refusal",
            "normalized_finish_reason": "refusal",
            "stop_reason": "refusal",
        },
    )


def test_a_person_is_needed_across_rounds_until_asked_again(add_model, store, admin):
    """#66 over the real history: three refusals in three rounds, then the administrator asks
    for it again and the next round asks the model once more."""
    answer = AIMessage(
        "",
        tool_calls=[tool_call(name=ANSWER_TOOL, args={"triage": "check_needed"}, id="call-1")],
    )
    spec = add_model("a", refusal(), refusal(), refusal(), answer)

    def run():
        return asyncio.run(round_of(spec, store).run([request("GHSA-1")]))

    for _ in range(3):
        last = run()
    [waiting] = last.needs_person
    assert (waiting.attempt.kind, waiting.failures_in_a_row) == ("refusal", 3)
    assert run().needs_person == (waiting,), "not asked again by itself"
    assert len(add_model.sent) == 3
    store.ask_again("GHSA-1", admin.id)
    [answered] = run().classified
    assert answered.answer.triage is Triage.CHECK_NEEDED
    assert len(add_model.sent) == 4


def test_a_reply_with_nul_is_kept_and_the_round_goes_on(add_model, store):
    nul = AIMessage(
        "",
        tool_calls=[
            tool_call(
                name=ANSWER_TOOL,
                args={"triage": "check_needed", "reason": "a\x00b"},
                id="call-1",
            )
        ],
    )
    spec = add_model("a", nul, AIMessage("\x00"), refusal())
    requests = [request(f"GHSA-{n}") for n in (1, 2, 3)]
    result = asyncio.run(round_of(spec, store).run(requests))
    assert [a.advisory_id for a in result.classified] == ["GHSA-1"]
    assert [u.attempt.advisory_id for u in result.unclassified] == ["GHSA-2", "GHSA-3"]
    assert store.attempts("GHSA-1", F1)[0].answer.reason == "a\ufffdb"
    assert store.attempts("GHSA-2", F1)[0].returned_text == "\ufffd"


def test_a_decision_keeps_the_answer_who_and_when(store, admin):
    """#65: an administrator's answer is kept with who set it and when."""
    made = store.decide("GHSA-1", Triage.CHECK_NEEDED, actor=admin.id, note="Uses mod_proxy")
    assert (made.advisory_id, made.triage, made.actor_id, made.actor) == (
        "GHSA-1",
        Triage.CHECK_NEEDED,
        admin.id,
        "admin",
    )
    assert made.at is not None
    assert store.decision("GHSA-1") == made
    assert store.decision("GHSA-2") is None


def test_a_history_without_administrators_has_no_decision():
    class Attempts(AttemptHistory):
        def attempts(self, advisory_id, fingerprint):
            return []

        def add(self, attempt):
            pass

    assert Attempts().decision("GHSA-1") is None


def _user(database, admin):
    users = UserStore(database)
    user = users.sign_up("user")
    users.approve(user.id, admin.id)
    return user.id


def _pending_admin(database, admin):
    users = UserStore(database)
    user = users.sign_up("waiting")
    return users.set_role(user.id, Role.ADMIN, admin.id).id


def _disabled_admin(database, admin):
    users = UserStore(database)
    user = users.sign_up("former")
    users.approve(user.id, admin.id)
    users.set_role(user.id, Role.ADMIN, admin.id)
    return users.disable(user.id, admin.id).id


@pytest.mark.parametrize(
    "actor",
    [_user, _pending_admin, _disabled_admin, lambda database, admin: 999],
    ids=["user", "pending administrator", "disabled administrator", "unknown"],
)
def test_only_an_approved_administrator_decides(store, database, admin, actor):
    """#64: the decision is the administrator's, never a model's or another user's (SEC-06)."""
    with pytest.raises(PermissionError):
        store.decide("GHSA-1", Triage.CHECK_NEEDED, actor=actor(database, admin))
    assert store.decision("GHSA-1") is None
    with database.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM classification_decisions").fetchone() == (
            0,
        )


def test_the_latest_decision_counts(store, admin):
    store.decide("GHSA-1", Triage.NO_FURTHER_CHECK, actor=admin.id)
    later = store.decide("GHSA-1", Triage.CHECK_NEEDED, actor=admin.id)
    store.decide("GHSA-2", Triage.MATCHING_IS_ENOUGH, actor=admin.id)
    assert store.decision("GHSA-1") == later


def test_asking_again_withdraws_a_decision(store, admin):
    """12/16 decision on #90, item 4: after asking again only what comes after counts. The
    decision stays in the table (proposal)."""
    store.decide("GHSA-1", Triage.CHECK_NEEDED, actor=admin.id)
    kept = store.decide("GHSA-2", Triage.CHECK_NEEDED, actor=admin.id)
    store.ask_again("GHSA-1", admin.id)
    assert store.decision("GHSA-1") is None
    assert store.decision("GHSA-2") == kept, "others keep theirs"
    with store.database.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM classification_decisions").fetchone() == (
            2,
        )


def test_a_decision_after_asking_again_counts(store, admin):
    store.decide("GHSA-1", Triage.CHECK_NEEDED, actor=admin.id)
    store.ask_again("GHSA-1", admin.id)
    later = store.decide("GHSA-1", Triage.NO_FURTHER_CHECK, actor=admin.id)
    assert store.decision("GHSA-1") == later


def test_a_decision_needs_one_of_the_three_answers(store, admin, database):
    with pytest.raises(ValueError):
        store.decide("GHSA-1", "probably_fine", actor=admin.id)
    with pytest.raises(psycopg.errors.CheckViolation), database.transaction() as c:
        c.execute(
            "INSERT INTO classification_decisions (advisory_id, triage, actor_id)"
            " VALUES ('GHSA-1', 'probably_fine', %s)",
            (admin.id,),
        )


@pytest.mark.parametrize(
    ("advisory_id", "note"),
    [
        ("", None),
        ("   ", None),
        ("\u200b", None),
        ("GHSA-1", " \n"),
        ("GHSA-1", ""),
        ("GHSA-1", "\x00"),
        ("GHSA-1", "\u200b"),
    ],
    ids=[
        "no id",
        "spaces for an id",
        "zero-width space for an id",
        "spaces for a note",
        "empty note",
        "NUL for a note",
        "zero-width space for a note",
    ],
)
def test_a_decision_needs_an_id_and_a_note_with_words(store, admin, advisory_id, note):
    with pytest.raises(ValueError):
        store.decide(advisory_id, Triage.CHECK_NEEDED, actor=admin.id, note=note)
    assert store.decision(advisory_id) is None


@pytest.mark.parametrize(
    ("values", "error"),
    [
        ("('', 'check_needed', NULL, %s)", psycopg.errors.CheckViolation),
        ("('GHSA-1', 'check_needed', '   ', %s)", psycopg.errors.CheckViolation),
        ("('GHSA-1', 'check_needed', NULL, NULL)", psycopg.errors.NotNullViolation),
        ("('GHSA-1', 'check_needed', NULL, 999)", psycopg.errors.ForeignKeyViolation),
    ],
    ids=["no id", "blank note", "no administrator", "unknown administrator"],
)
def test_the_table_takes_no_decision_without_its_parts(store, admin, database, values, error):
    statement = "INSERT INTO classification_decisions (advisory_id, triage, note, actor_id) VALUES "
    with pytest.raises(error), database.transaction() as c:
        c.execute(statement + values, (admin.id,) if "%s" in values else ())


def test_the_note_is_kept_but_not_read_back(store, admin, database):
    """#65 keeps the administrator's note in the history; #67 never passes it on, so nothing
    that reads a decision has it."""
    note = "Only on db1.internal behind the VPN"
    made = store.decide("GHSA-1", Triage.CHECK_NEEDED, actor=admin.id, note=note)
    with database.transaction() as connection:
        assert connection.execute("SELECT note FROM classification_decisions").fetchall() == [
            (note,)
        ]
    found = store.decision("GHSA-1")
    assert found == made
    assert "note" not in {name for name in ClassificationDecision.__dataclass_fields__}
    assert "db1.internal" not in repr(found)


def test_an_id_postgres_cannot_hold_is_kept_as_the_history_keeps_it(store, admin):
    """The classifier asks with the ID cleaned for storing; the record may still have NUL."""
    made = store.decide("GHSA-\x00x", Triage.CHECK_NEEDED, actor=admin.id, note="a\x00b")
    assert made.advisory_id == "GHSA-\ufffdx"
    assert store.decision("GHSA-\ufffdx") == made
    assert store.decision("GHSA-\x00x") == made


@pytest.mark.parametrize(
    ("raw", "cleaned"), [("GHSA-\x00x", "GHSA-\ufffdx"), ("GHSA-\ud800y", "GHSA-\ufffdy")]
)
def test_asking_again_with_the_id_that_decided_withdraws_it(store, admin, raw, cleaned):
    """The ID that set an answer also withdraws it: asking again cleans it as deciding does,
    and hides the attempts the classifier kept under the cleaned ID too."""
    store.decide(raw, Triage.CHECK_NEEDED, actor=admin.id)
    store.add(ClassificationAttempt.refused(cleaned, F1, "no"))
    store.ask_again(raw, admin.id)
    assert store.decision(raw) is None
    assert store.decision(cleaned) is None
    assert store.attempts(cleaned, F1) == []


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE classification_decisions SET triage = 'no_further_check'",
        "DELETE FROM classification_decisions",
    ],
)
def test_app_cannot_change_or_delete_decisions(store, admin, database, statement):
    store.decide("GHSA-1", Triage.CHECK_NEEDED, actor=admin.id)
    with pytest.raises(psycopg.errors.InsufficientPrivilege), database.transaction() as c:
        c.execute(statement)


@pytest.mark.parametrize(
    "actor",
    [_user, _pending_admin, _disabled_admin],
    ids=["user", "pending administrator", "disabled administrator"],
)
def test_only_an_approved_administrator_asks_again(store, database, admin, actor):
    """12/18 decision 15: asking again withdraws an administrator's answer, so only an
    approved administrator may, as with deciding."""
    store.decide("GHSA-1", Triage.CHECK_NEEDED, actor=admin.id)
    with pytest.raises(PermissionError):
        store.ask_again("GHSA-1", actor(database, admin))
    assert store.decision("GHSA-1") is not None
    with database.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM classification_reasks").fetchone() == (0,)


@pytest.mark.parametrize("advisory_id", ["MAL-2026-1", "MAL-\x00x"])
def test_a_malicious_record_takes_no_decision(store, admin, advisory_id):
    """12/18 decision 16: code answers MAL- records, so the store refuses an answer for one,
    whatever way it comes (proposal)."""
    with pytest.raises(ValueError, match="malicious"):
        store.decide(advisory_id, Triage.CHECK_NEEDED, actor=admin.id)
    assert store.decision(advisory_id) is None


def test_a_decision_keeps_the_data_it_was_made_on(store, admin):
    """classification-admin-api.md: the result message tells when the data changed since."""
    data = ClassificationRequest("GHSA-1", F1, '{"id": "GHSA-1"}').data_fingerprint
    made = store.decide("GHSA-1", Triage.CHECK_NEEDED, actor=admin.id, data_fingerprint=data)
    assert made.data_fingerprint == data
    assert store.decision("GHSA-1") == made
    without = store.decide("GHSA-2", Triage.CHECK_NEEDED, actor=admin.id)
    assert store.decision("GHSA-2") == without and without.data_fingerprint is None


@pytest.mark.parametrize("fingerprint", ["f1", "F" * 64, ""])
def test_the_data_fingerprint_must_be_a_sha256(store, admin, database, fingerprint):
    with pytest.raises(ValueError, match="SHA-256"):
        store.decide("GHSA-1", Triage.CHECK_NEEDED, actor=admin.id, data_fingerprint=fingerprint)
    with pytest.raises(psycopg.errors.CheckViolation), database.transaction() as c:
        c.execute(
            "INSERT INTO classification_decisions (advisory_id, triage, actor_id, data_fingerprint)"
            " VALUES ('GHSA-1', 'check_needed', %s, %s)",
            (admin.id, fingerprint),
        )


def test_the_standing_decisions_are_one_for_each_vulnerability(store, admin):
    store.decide("GHSA-2", Triage.NO_FURTHER_CHECK, actor=admin.id)
    later = store.decide("GHSA-2", Triage.CHECK_NEEDED, actor=admin.id)
    first = store.decide("GHSA-1", Triage.MATCHING_IS_ENOUGH, actor=admin.id)
    store.decide("GHSA-3", Triage.CHECK_NEEDED, actor=admin.id)
    store.ask_again("GHSA-3", admin.id)
    assert store.decided() == [first, later]


def test_every_attempt_since_asking_again_comes_with_its_time(store, admin):
    """For the administrators' page: every fingerprint, oldest first (#66)."""
    store.add(ClassificationAttempt.refused("GHSA-1", F1, "before"))
    store.ask_again("GHSA-1", admin.id)
    attempts = [
        ClassificationAttempt.refused("GHSA-1", F1, "cyber"),
        ClassificationAttempt.invalid("GHSA-1", F2, "?"),
    ]
    for attempt in attempts:
        store.add(attempt)
    store.add(ClassificationAttempt.refused("GHSA-2", F1, "other"))
    kept = store.since_asked_again("GHSA-1")
    assert [attempt for _, attempt in kept] == attempts
    assert kept[0][0] <= kept[1][0]
