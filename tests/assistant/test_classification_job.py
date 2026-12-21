"""#67, #52: new vulnerabilities are classified, checks written, and the result told (AGT-05)."""

import asyncio
from datetime import UTC, date, datetime
from unittest.mock import AsyncMock, create_autospec

import httpx
import pytest
from langchain_core.messages import AIMessage
from langchain_core.messages.tool import tool_call

from agent.advisories import NVD, Advisory, AdvisoryStore, KevClient, KevStore, nvd_advisory
from agent.assistant import (
    AttemptHistory,
    CheckWriter,
    CheckWritingAttempt,
    CheckWritingOutcome,
    CheckWritingResult,
    ClassificationJob,
    ClassificationRound,
    ClassificationStore,
    Classifier,
    MainConversations,
    PostedResult,
    Redactor,
    TaskAgent,
    Triage,
    classification_job,
)
from agent.assistant.task_agent import ANSWER_TOOL
from agent.notify import Delivery, Notification, NotificationError, NotificationLog
from agent.results import Finding, FixStatus, ServerReport, Unknown, UnknownReason
from agent.scan import AdvisoryEventKind, AdvisoryEventStore, Scanner
from agent.servers import Server, ServerStore

SINCE = date(2026, 12, 1)
NEW = Advisory(
    "CVE-2026-1",
    "Debian:12",
    "openssl",
    summary="Heap overflow in the TLS parser",
    published=datetime(2026, 12, 2, 0, 30, tzinfo=UTC),
)
ON_THE_DAY = Advisory(
    "CVE-2026-2",
    "Debian:12",
    "nginx",
    summary="Published on the day set",
    published=datetime(2026, 12, 1, 23, 59, tzinfo=UTC),
)
UNDATED = Advisory("CVE-2026-3", "Debian:12", "zlib", summary="No publication date")
KEV = Advisory(
    "DSA-5000-1",
    "Debian:12",
    "bash",
    aliases=("CVE-2014-6271",),
    summary="Shellshock",
    published=datetime(2014, 9, 24, tzinfo=UTC),
)
MAL = Advisory(
    "MAL-2026-1",
    "npm",
    "evil",
    summary="Steals tokens",
    malicious=True,
    published=datetime(2026, 12, 5, tzinfo=UTC),
)
RECORDS = (NEW, ON_THE_DAY, UNDATED, KEV, MAL)
CATALOG = {"vulnerabilities": [{"cveID": "CVE-2014-6271"}, {"cveID": "CVE-2021-44228"}]}


class History(AttemptHistory):
    def __init__(self):
        self.added = []

    def attempts(self, advisory_id, fingerprint):
        return [
            a for a in self.added if (a.advisory_id, a.fingerprint) == (advisory_id, fingerprint)
        ]

    def add(self, attempt):
        self.added.append(attempt)


def answer(triage="check_needed"):
    args = {"triage": triage, "reason": "Depends on a module"}
    return AIMessage("", tool_calls=[tool_call(name=ANSWER_TOOL, args=args, id="1")])


async def _each(records):
    for record in records:
        yield record


def found(server, advisory, version="1.0"):
    return Finding(
        server, advisory.id, advisory.ecosystem, advisory.package, version, FixStatus.AVAILABLE
    )


@pytest.fixture
def advisories(tmp_path):
    store = AdvisoryStore(tmp_path / "advisories.db")
    for release in ("Debian:12", "npm"):
        kept = [record for record in RECORDS if record.ecosystem == release]
        asyncio.run(store.merge(release, _each(kept), datetime.now(UTC)))
    return store


@pytest.fixture
def servers():
    store = create_autospec(ServerStore, instance=True)
    store.all.return_value = [
        Server("web1", "10.0.0.1", "scan", "/key", "key"),
        Server("db1", "10.0.0.2", "scan", "/key", "key"),
    ]
    return store


@pytest.fixture
def scanner():
    scanning = create_autospec(Scanner, instance=True)
    scanning.reevaluate.return_value = [
        ServerReport("web1", tuple(found("web1", record) for record in RECORDS)),
        ServerReport("db1", (found("db1", NEW, "3.0.9-1"),)),
    ]
    return scanning


def kev_answering(response):
    return KevClient(httpx.MockTransport(lambda request: response))


@pytest.fixture
def parts(tmp_path, servers, scanner, advisories):
    """What a job is made of, but the model and who receives the result."""
    return {
        "servers": servers,
        "scanner": scanner,
        "advisories": advisories,
        "kev": kev_answering(httpx.Response(200, json=CATALOG)),
        "kev_store": KevStore(tmp_path / "kev.json"),
        "events": create_autospec(AdvisoryEventStore, instance=True),
        "mains": create_autospec(MainConversations, instance=True),
        "notifications": create_autospec(NotificationLog, instance=True),
    }


def job(parts, spec, recipients=(1,), history=None, **limits):
    store = create_autospec(ServerStore, instance=True)
    store.all.return_value = []
    asking = TaskAgent(spec, [], Redactor(store))
    classifier = Classifier(ClassificationRound(asking, history or History(), **limits))
    return ClassificationJob(classifier=classifier, recipients=lambda: list(recipients), **parts)


def run(made, channels=(), **how):
    return asyncio.run(made.run(SINCE, channels, **how))


def test_new_ones_are_published_after_the_date_and_kev_is_by_id_or_alias(parts, add_model):
    """2026-12-20: new if published after VULN_AGENT_NEW_SINCE, by the date in UTC; the day
    itself is not after it, and a record without a date never is. KEV by the CISA list."""
    done = run(job(parts, add_model("a", answer(), answer("no_further_check"))))
    event = done.classified.event
    assert [a.id for a in event.new] == ["CVE-2026-1"]
    assert [a.id for a in event.kev] == ["DSA-5000-1"]
    assert [a.id for a in event.malicious] == ["MAL-2026-1"]
    assert event.kind is AdvisoryEventKind.ADVISORIES_CHANGED
    assert done.classified.answered(Triage.CHECK_NEEDED) == ("CVE-2026-1",)
    assert done.classified.answered(Triage.NO_FURTHER_CHECK) == ("DSA-5000-1",)
    parts["scanner"].reevaluate.assert_awaited_once_with(["web1", "db1"])
    parts["events"].add.assert_called_once_with(event)


def test_every_recipient_gets_the_same_result_from_one_model_run(parts, add_model):
    """The lead, 2026-12-20: thirty users do not mean thirty model runs. The model is asked once
    for the one vulnerability, and the same message is posted to each main conversation."""
    users = list(range(1, 31))
    parts["scanner"].reevaluate.return_value = [ServerReport("web1", (found("web1", NEW),))]
    done = run(job(parts, add_model("a", answer()), recipients=users))
    assert len(add_model.sent) == 1, "one model call, however many receive the result"
    posts = parts["mains"].post.call_args_list
    assert [call.args[0] for call in posts] == users
    assert {call.args[1] for call in posts} == {PostedResult(classification=done.message)}
    assert all(len(call.args) == 2 and not call.kwargs for call in posts), "no model named"
    assert done.posted == 30


def test_the_message_is_what_code_wrote(parts, add_model):
    done = run(job(parts, add_model("a", answer(), answer())))
    assert done.message.startswith("Classification after the vulnerability data was updated")
    assert "CVE-2026-1: db1 (Debian:12 openssl 3.0.9-1), web1 (Debian:12 openssl 1.0)" in (
        done.message
    )
    assert "10.0.0" not in done.message, "registered names only (SEC-04)"
    assert "Depends on a module" not in done.message, "not the model's reason"


def test_what_nvd_found_is_classified_and_written_about_too(parts, add_model, writer, nvd_store):
    """#108: new by NVD's publication date, and in KEV by its CVE id."""
    nvd = nvd_store(
        ("CVE-2026-50", "2026-12-20T00:00:00.000", "A new flaw in mp4."),
        ("CVE-2021-44228", "2021-12-10T00:00:00.000", "Old, in KEV."),
        ("CVE-2020-51", "2020-01-01T00:00:00.000", "Old."),
    )
    found = [
        Finding("web1", each, NVD, "nginx", "1.24.0-1", FixStatus.UPSTREAM)
        for each in ("CVE-2026-50", "CVE-2021-44228", "CVE-2020-51")
    ]
    parts["scanner"].reevaluate.return_value = [ServerReport("web1", tuple(found))]
    done = run(job({**parts, "nvd": nvd}, add_model("a", answer(), answer("no_further_check"))))
    event = done.classified.event
    assert [a.id for a in event.new] == ["CVE-2026-50"]
    assert [a.id for a in event.kev] == ["CVE-2021-44228"]
    assert "- CVE-2026-50: web1 (NVD nginx 1.24.0-1)" in done.message
    writer.write.assert_awaited_once_with((nvd_advisory(nvd.get("CVE-2026-50"), "nginx"),))


def test_the_limit_leaves_the_rest_for_the_next_run(parts, add_model):
    done = run(job(parts, add_model("a", answer()), max_asked=1))
    assert done.classified.result.not_asked == ("DSA-5000-1",)
    assert len(add_model.sent) == 1
    assert "DSA-5000-1" in done.message


def test_without_a_model_code_classifies_and_the_result_says_so(parts):
    """2026-12-20: the vulnerabilities on the servers are classified without a model too."""
    done = run(job(parts, None))
    assert done.classified.answered(Triage.MATCHING_IS_ENOUGH) == (
        "MAL-2026-1",
        "CVE-2026-1",
        "DSA-5000-1",
    )
    assert done.classified.result.not_asked == ()
    assert "- CVE-2026-1, answered by code until a model is set: " in done.message
    assert "Not asked" not in done.message
    assert done.posted == 1


def test_the_channels_are_told_the_same_message(parts, add_model, monkeypatch):
    sender = AsyncMock(return_value=[Delivery("email"), Delivery("slack")])
    monkeypatch.setattr(classification_job, "send_all", sender)
    done = run(job(parts, add_model("a", answer(), answer())), ["email", "slack", "email"])
    sender.assert_awaited_once_with(
        ["email", "slack"], Notification("New vulnerabilities classified", done.message)
    )
    parts["notifications"].record.assert_called_once_with([Delivery("email"), Delivery("slack")])
    assert done.channels == ("email", "slack")
    assert len(add_model.sent) == 2


def test_a_channel_that_fails_is_recorded_after_the_posts(parts, add_model, monkeypatch):
    deliveries = [Delivery("email", "SMTPException"), Delivery("slack")]
    sender = AsyncMock(side_effect=NotificationError("email failed", deliveries=deliveries))
    monkeypatch.setattr(classification_job, "send_all", sender)
    with pytest.raises(NotificationError):
        run(job(parts, add_model("a", answer(), answer()), recipients=(1, 2)), ["email", "slack"])
    assert parts["mains"].post.call_count == 2, "the main conversations were posted to first"
    parts["notifications"].record.assert_called_once_with(tuple(deliveries))


def test_the_kev_list_is_kept_and_used_when_it_cannot_be_downloaded(parts, add_model):
    run(job(parts, add_model("a", answer(), answer())))
    assert parts["kev_store"].load()[0] == frozenset({"CVE-2014-6271", "CVE-2021-44228"})
    parts["kev"] = kev_answering(httpx.Response(503))
    done = run(job(parts, add_model("b", answer(), answer())))
    assert [a.id for a in done.classified.event.kev] == ["DSA-5000-1"]
    day = datetime.now(UTC).date().isoformat()
    assert done.message.endswith(
        f"The KEV list could not be downloaded: the one of {day} was used."
    )


def test_without_any_kev_list_only_new_ones_are_chosen(parts, add_model):
    parts["kev"] = kev_answering(httpx.Response(503))
    done = run(job(parts, add_model("a", answer())))
    assert done.classified.event.kev == ()
    assert done.message.endswith(classification_job.NO_KEV)


def test_outdated_vulnerability_data_is_told(parts, add_model, scanner):
    unknown = Unknown("vulnerability data", UnknownReason.ADVISORIES_OUTDATED, "AdvisoryError")
    report = scanner.reevaluate.return_value[0]
    scanner.reevaluate.return_value[0] = ServerReport(
        report.server, report.findings, unknowns=(unknown,)
    )
    done = run(job(parts, add_model("a", answer(), answer())))
    assert classification_job.OUTDATED in done.message
    assert done.classified.event.new, "the data kept before is still classified"


def test_an_event_without_vulnerabilities_is_recorded_and_told(parts, add_model, scanner):
    scanner.reevaluate.return_value = [ServerReport("web1")]
    done = run(job(parts, add_model("a")))
    [(event,), _] = parts["events"].add.call_args
    assert event.advisories == ()
    assert add_model.sent == []
    assert done.posted == 1
    assert "0 vulnerabilities" in done.message


def test_the_answers_are_kept_and_not_asked_again(parts, add_model, database, empty_database):
    """#65 over the database: the next run takes the answers the history has."""
    parts["events"] = AdvisoryEventStore(database)
    history = ClassificationStore(database)
    spec = add_model("a", answer(), answer())
    run(job(parts, spec, history=history))
    second = run(job(parts, spec, history=history))
    assert len(add_model.sent) == 2
    assert {a.advisory_id for a in second.classified.earlier} == {"CVE-2026-1", "DSA-5000-1"}
    assert [e.new for e in parts["events"].recent()] == [("CVE-2026-1",)] * 2


@pytest.fixture
def writer(parts):
    """Writes a check for the first vulnerability, and none for the second."""
    writer = create_autospec(CheckWriter, instance=True)
    writer.write.return_value = CheckWritingResult(
        (
            CheckWritingAttempt(
                "CVE-2026-1", "0" * 64, CheckWritingOutcome.WRITTEN, ("auto-CVE-2026-1", 1)
            ),
            CheckWritingAttempt("DSA-5000-1", "0" * 64, CheckWritingOutcome.CANNOT_TELL),
        )
    )
    parts["writer"] = writer
    return writer


def test_checks_are_written_for_those_that_need_one_and_tried_where_they_were_found(
    parts, add_model, writer
):
    """AGT-05 steps 4 and 5. Neither a verdict nor that there is one goes into the message."""
    done = run(job(parts, add_model("a", answer(), answer())))
    writer.write.assert_awaited_once_with((NEW, KEV))
    writer.try_out.assert_awaited_once()
    name, version, servers = writer.try_out.await_args.args
    assert (name, version, sorted(servers)) == ("auto-CVE-2026-1", 1, ["db1", "web1"])
    assert "Checks written (1), as drafts:\n- auto-CVE-2026-1 version 1, for CVE-2026-1" in (
        done.message
    )
    assert "vulnerable" not in done.message
    parts["mains"].post.assert_called_once_with(1, PostedResult(classification=done.message))


def test_writing_that_fails_is_told_and_the_classification_still_goes_out(
    parts, add_model, writer, monkeypatch
):
    """AGT-05: administrators know that it failed. By its type: a message may hold a secret."""
    writer.write.side_effect = OSError("10.0.0.1: hunter2")
    done = run(job(parts, add_model("a", answer(), answer("no_further_check"))))
    assert "Check needed (1):" in done.message
    assert done.message.endswith("\n\nWriting checks failed (OSError).")
    assert (done.posted, done.writing) == (1, None)


def test_a_draft_that_cannot_be_tried_is_still_told(parts, add_model, writer):
    writer.try_out.side_effect = OSError("no interpreter")
    done = run(job(parts, add_model("a", answer(), answer())))
    assert "Checks written (1)" in done.message and done.posted == 1


def test_a_daily_run_tells_only_what_it_asked(parts, add_model, writer):
    """2026-12-21: or every earlier answer would be told again every day."""
    history = History()
    spec = add_model("a", answer(), answer("no_further_check"))
    first = run(job(parts, spec, history=history, max_asked=1), only_new=True)
    assert first.message.startswith(
        "Classification after the vulnerability data was updated: asked about 1 of 3"
        " vulnerabilities.\n\nCheck needed (1):\n- CVE-2026-1: "
    )
    assert "MAL-2026-1" not in first.message, "code's answer is the same every day"
    second = run(job(parts, spec, history=history, max_asked=1), only_new=True)
    assert "No further check needed (1)" in second.message
    assert "- CVE-2026-1:" not in second.message.partition("Checks written")[0]


def test_a_daily_run_with_nothing_to_ask_tells_nothing(parts, add_model, writer):
    history = History()
    spec = add_model("a", answer("no_further_check"), answer("no_further_check"))
    run(job(parts, spec, history=history), only_new=True)
    parts["mains"].post.reset_mock()
    writer.write.return_value = CheckWritingResult()
    done = run(job(parts, spec, history=history), ["email"], only_new=True)
    parts["mains"].post.assert_not_called()
    assert (done.posted, done.channels) == (0, ())
    # The command still answers whoever ran it.
    assert run(job(parts, spec, history=history)).posted == 1


def test_a_daily_run_without_a_usable_model_says_so(parts, writer):
    """AGT-05: such as when the model is set and its key is not."""
    writer.write.return_value = CheckWritingResult()
    done = run(job(parts, None), only_new=True)
    assert "Not asked (2): no model is set for classification, or it cannot be created" in (
        done.message
    )
    assert done.posted == 1


def test_a_failed_daily_run_is_told_in_the_chat_and_to_the_channels(parts, monkeypatch):
    sender = AsyncMock(return_value=[Delivery("email")])
    monkeypatch.setattr(classification_job, "send_all", sender)
    made = job(parts, None, recipients=(1, 2))
    parts["mains"].post.side_effect = [None, OSError("down")]
    asyncio.run(made.tell_failure("DatabaseError", ["email"]))
    told = "Classifying new vulnerabilities failed (DatabaseError)."
    assert parts["mains"].post.call_args_list[0].args == (1, PostedResult(classification=told))
    sender.assert_awaited_once_with(
        ["email"], Notification("Classifying new vulnerabilities failed", told)
    )


@pytest.mark.parametrize(
    ("recipients", "channels", "can"), [((1,), [], True), ((), ["email"], True), ((), [], False)]
)
def test_whether_anyone_would_hear_of_it(parts, recipients, channels, can):
    assert job(parts, None, recipients=recipients).can_tell(channels) is can
