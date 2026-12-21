"""AGT-05, #65, #66: the administrators' API for how new vulnerabilities were classified.

Administrators set an answer or have a vulnerability asked again straight into the store, never
through a conversation, and nothing here calls a model (SRV-04, AGT-04).
"""

import asyncio
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from unittest.mock import create_autospec

import pytest
from fastapi.testclient import TestClient

from agent.advisories import NVD, Advisory, nvd_advisory
from agent.application import Application
from agent.assistant import (
    ClassificationAnswer,
    ClassificationAttempt,
    ClassificationRequest,
    Triage,
    build_tools,
)
from agent.checks import CheckStore
from agent.probes import FactCatalog
from agent.scan import AdvisoryEvent, AdvisoryEventKind, AffectedPackage, Scanner
from agent.servers import ServerStore
from agent.users import Role
from agent.web import create_app
from agent.web.page_access import SESSION_COOKIE

GUARD = {"X-Vuln-Agent": "1"}
KIND = AdvisoryEventKind.ADVISORIES_CHANGED

ANSWERED = Advisory("CVE-2026-1", "Debian:12", "openssl", summary="Heap overflow")
STUCK = Advisory("CVE-2026-2", "Debian:12", "nginx", summary="Only with the mp4 module")
WAITING = Advisory("CVE-2026-3", "Debian:12", "zlib", summary="Inflate overflow")
UNASKED = Advisory("CVE-2026-4", "Debian:12", "curl", summary="Cookie leak")
DECIDED = Advisory("CVE-2020-1", "Debian:12", "bash", summary="Command injection")
MAL = Advisory("MAL-2026-1", "npm", "evil", summary="Steals tokens", malicious=True)
EARLIER = Advisory("CVE-2019-1", "Debian:12", "sudo", summary="In an earlier event only")
RECORDS = (ANSWERED, STUCK, WAITING, UNASKED, DECIDED, MAL, EARLIER)


async def _each(records):
    for record in records:
        yield record


def place(advisory, server, version="1.0", location=None):
    return AffectedPackage(
        advisory.id, server, advisory.ecosystem, advisory.package, version, location
    )


def fingerprint(advisory):
    return ClassificationRequest.about(advisory).fingerprint


def change(application, record, **changes):
    """The vulnerability data as a later download brings it: the record replaced or withdrawn."""
    changed = replace(record, **changes)
    asyncio.run(application.advisories.merge(record.ecosystem, _each([changed]), datetime.now(UTC)))


@pytest.fixture
def application(tmp_path, database, empty_database):
    made = Application(tmp_path, database)
    for release in ("Debian:12", "npm"):
        kept = [record for record in RECORDS if record.ecosystem == release]
        asyncio.run(made.advisories.merge(release, _each(kept), datetime.now(UTC)))
    return made


@pytest.fixture
def admin(application):
    return application.users.create_admin("admin")


@pytest.fixture
def recorded(application, admin):
    """Two events, the latest with a vulnerability in each state, and their history."""
    events, history = application.advisory_events, application.classifications
    now = datetime.now(UTC)
    events.add(
        AdvisoryEvent(KIND, (EARLIER,), affected=(place(EARLIER, "db1"),)), now - timedelta(1)
    )
    events.add(
        AdvisoryEvent(
            KIND,
            (ANSWERED, STUCK, WAITING, UNASKED),
            (DECIDED,),
            (MAL,),
            ("db1", "web1"),
            (
                place(ANSWERED, "web1", "3.0.11"),
                place(ANSWERED, "db1", "3.0.9"),
                place(STUCK, "web1"),
                place(WAITING, "db1"),
                place(UNASKED, "web1", location="/srv/10.0.0.9/app"),
                place(DECIDED, "db1"),
                place(MAL, "web1"),
            ),
        ),
        now,
    )
    answer = ClassificationAnswer(triage=Triage.NO_FURTHER_CHECK, reason="<b>Rare</b>")
    history.add(ClassificationAttempt.answered(ANSWERED.id, "0" * 64, answer))
    history.add(ClassificationAttempt.answered(ANSWERED.id, fingerprint(ANSWERED), answer))
    for text in ("one", "two", "three"):
        history.add(ClassificationAttempt.invalid(STUCK.id, fingerprint(STUCK), text))
    history.add(ClassificationAttempt.failed(WAITING.id, fingerprint(WAITING), "TimeoutError"))
    history.decide(DECIDED.id, Triage.CHECK_NEEDED, actor=admin.id, note="Ask ops")
    history.decide(EARLIER.id, Triage.MATCHING_IS_ENOUGH, actor=admin.id)
    history.decide("CVE-2018-1", Triage.NO_FURTHER_CHECK, actor=admin.id)
    return application


def page(application, production=False):
    app = create_app(application, hosts=["testserver"], production=production)
    return TestClient(app, base_url="https://testserver", headers=GUARD)


@pytest.fixture
def client(application):
    return page(application)


def test_the_list_shows_where_each_vulnerability_stands(client, recorded):
    """classification-admin-api.md: the latest event's new, KEV and MAL- vulnerabilities, then
    those only an administrator's answer stands for, each with its state (#66)."""
    listed = client.get("/api/classifications").json()
    blank = {"triage": None, "decided_by": None, "failure": None, "error_type": None}
    blank |= {"failures_in_a_row": None, "data_changed": False}
    assert listed == [
        {
            **blank,
            "advisory_id": "CVE-2026-1",
            "category": "new",
            "servers": ["db1", "web1"],
            "status": "answered",
            "triage": "no_further_check",
        },
        {
            **blank,
            "advisory_id": "CVE-2026-2",
            "category": "new",
            "servers": ["web1"],
            "status": "needs_person",
            "failure": "invalid",
            "failures_in_a_row": 3,
        },
        {
            **blank,
            "advisory_id": "CVE-2026-3",
            "category": "new",
            "servers": ["db1"],
            "status": "unclassified",
            "failure": "error",
            "error_type": "TimeoutError",
            "failures_in_a_row": 0,
        },
        {
            **blank,
            "advisory_id": "CVE-2026-4",
            "category": "new",
            "servers": ["web1"],
            "status": "not_asked",
        },
        {
            **blank,
            "advisory_id": "CVE-2020-1",
            "category": "kev",
            "servers": ["db1"],
            "status": "decided",
            "triage": "check_needed",
            "decided_by": "admin",
        },
        {
            **blank,
            "advisory_id": "MAL-2026-1",
            "category": "malicious",
            "servers": ["web1"],
            "status": "by_code",
        },
        {
            **blank,
            "advisory_id": "CVE-2018-1",
            "category": None,
            "servers": [],
            "status": "decided",
            "triage": "no_further_check",
            "decided_by": "admin",
        },
        {
            **blank,
            "advisory_id": "CVE-2019-1",
            "category": "new",
            "servers": ["db1"],
            "status": "decided",
            "triage": "matching_is_enough",
            "decided_by": "admin",
        },
    ]
    shown = client.get("/api/classifications").text
    for hidden in ("10.0.0", "/srv", "Ask ops", "Rare"):
        assert hidden not in shown, "no address, location, note or model text in the list"


def test_the_list_is_empty_before_any_event(client):
    assert client.get("/api/classifications").json() == []


def test_one_vulnerability_shows_its_attempts_since_asked_again(client, recorded):
    """The model's text is for administrators to read here, never a tool's (AGT-04, SEC-06)."""
    shown = client.get("/api/classifications/CVE-2026-1").json()
    assert (shown["status"], shown["decision"]) == ("answered", None)
    assert [(a["fingerprint"], a["current"]) for a in shown["attempts"]] == [
        ("0" * 64, False),
        (fingerprint(ANSWERED), True),
    ]
    assert shown["attempts"][1]["reason"] == "<b>Rare</b>", "kept as text, never as HTML"
    assert shown["attempts"][1]["at"] >= shown["attempts"][0]["at"]


def test_an_administrators_answer_is_shown_without_its_note(client, recorded, application):
    shown = client.get("/api/classifications/CVE-2020-1").json()
    decision = application.classifications.decision(DECIDED.id)
    assert shown["decision"] == {
        "triage": "check_needed",
        "decided_by": "admin",
        "at": decision.at.isoformat().replace("+00:00", "Z"),
    }
    assert "Ask ops" not in client.get("/api/classifications/CVE-2020-1").text


def test_an_id_no_event_holds_and_nobody_decided_is_not_found(client, recorded):
    assert client.get("/api/classifications/GHSA-none").status_code == 404
    assert client.get("/api/classifications/CVE-2018-1").status_code == 200


def test_an_administrator_sets_the_answer_with_the_data_it_was_set_on(
    client, recorded, application
):
    response = client.post(
        "/api/classifications/CVE-2026-2/decision",
        json={"triage": "check_needed", "note": "Seen on web1"},
    )
    assert response.status_code == 200
    assert response.json()["triage"] == "check_needed"
    assert response.json()["decided_by"] == "admin"
    decision = application.classifications.decision(STUCK.id)
    assert decision.triage is Triage.CHECK_NEEDED
    assert decision.data_fingerprint == ClassificationRequest.about(STUCK).data_fingerprint
    listed = {item["advisory_id"]: item for item in client.get("/api/classifications").json()}
    assert listed["CVE-2026-2"]["status"] == "decided"


def test_an_answer_on_a_vulnerability_nvd_found_is_set_on_the_nvd_record(
    client, application, admin, nvd_store
):
    """#108: a vulnerability found through NVD is read from NVD's data, as the event took it, so
    the answer keeps the data it was set on."""
    nvd_store(("CVE-2026-50", "2026-12-01T00:00:00.000", "Overflow in mp4."))
    record = nvd_advisory(application.nvd.get("CVE-2026-50"), "nginx")
    found = AffectedPackage(record.id, "web1", NVD, "nginx", "1.24.0-1~bookworm")
    application.advisory_events.add(AdvisoryEvent(KIND, (record,), affected=(found,)))
    response = client.post(
        "/api/classifications/CVE-2026-50/decision", json={"triage": "check_needed"}
    )
    assert response.status_code == 200
    decision = application.classifications.decision("CVE-2026-50")
    assert decision.data_fingerprint == ClassificationRequest.about(record).data_fingerprint


def test_an_answer_on_data_that_did_not_change_is_not_marked(client, recorded):
    """12/18 decision 19: only a change to the record's data since the answer is told."""
    client.post("/api/classifications/CVE-2026-2/decision", json={"triage": "check_needed"})
    listed = {item["advisory_id"]: item for item in client.get("/api/classifications").json()}
    assert (listed["CVE-2026-2"]["status"], listed["CVE-2026-2"]["data_changed"]) == (
        "decided",
        False,
    )
    assert client.get("/api/classifications/CVE-2026-2").json()["data_changed"] is False


def test_an_answer_is_marked_once_its_data_changed(client, recorded, application):
    """12/18 decision 19: the description changed since the administrator set the answer, as the
    result message tells. The answer still stands: it is not asked again (#65)."""
    client.post("/api/classifications/CVE-2026-2/decision", json={"triage": "check_needed"})
    change(application, STUCK, summary="Only with the mp4 or hls module")
    listed = {item["advisory_id"]: item for item in client.get("/api/classifications").json()}
    assert listed["CVE-2026-2"]["status"] == "decided"
    assert listed["CVE-2026-2"]["triage"] == "check_needed"
    assert listed["CVE-2026-2"]["data_changed"] is True
    assert client.get("/api/classifications/CVE-2026-2").json()["data_changed"] is True
    others = [item for item in listed.values() if item["advisory_id"] != "CVE-2026-2"]
    assert not any(item["data_changed"] for item in others)


def test_an_answer_set_before_its_data_was_kept_is_never_marked(client, recorded, application):
    """An answer set without the data's fingerprint cannot tell a change, so it is not marked."""
    assert application.classifications.decision(DECIDED.id).data_fingerprint is None
    change(application, DECIDED, summary="Command injection through the environment")
    listed = {item["advisory_id"]: item for item in client.get("/api/classifications").json()}
    assert (listed["CVE-2020-1"]["status"], listed["CVE-2020-1"]["data_changed"]) == (
        "decided",
        False,
    )
    assert client.get("/api/classifications/CVE-2020-1").json()["data_changed"] is False


def test_an_answer_whose_record_is_gone_is_not_marked(client, recorded, application):
    """With no record in the vulnerability data, nothing tells what it says now."""
    client.post("/api/classifications/CVE-2026-2/decision", json={"triage": "check_needed"})
    change(application, STUCK, withdrawn=True)
    shown = client.get("/api/classifications/CVE-2026-2").json()
    assert (shown["status"], shown["data_changed"]) == ("decided", False)


def test_an_answer_no_kept_event_holds_is_not_marked(client, recorded, application, admin):
    """A record is looked up through the packages of the event that holds it. With no kept event
    holding the vulnerability, its record is not looked up, so a change cannot be told."""
    lone = Advisory("CVE-2017-1", "Debian:12", "tar", summary="Path traversal")
    change(application, lone)
    kept = ClassificationRequest.about(lone).data_fingerprint
    application.classifications.decide(
        lone.id, Triage.CHECK_NEEDED, actor=admin.id, data_fingerprint=kept
    )
    change(application, lone, summary="Path traversal through symlinks")
    assert ClassificationRequest.about(replace(lone, summary="x")).data_fingerprint != kept
    listed = {item["advisory_id"]: item for item in client.get("/api/classifications").json()}
    shown = listed[lone.id]
    assert (shown["category"], shown["status"], shown["data_changed"]) == (None, "decided", False)


@pytest.mark.parametrize(
    "path, body, status",
    [
        ("GHSA-none", {"triage": "check_needed"}, 404),
        ("CVE-2018-1", {"triage": "check_needed"}, 404),
        ("MAL-2026-1", {"triage": "check_needed"}, 400),
        ("CVE-2026-2", {"triage": "probably_fine"}, 422),
        ("CVE-2026-2", {}, 422),
        ("CVE-2026-2", {"triage": "check_needed", "note": " \n"}, 400),
    ],
    ids=["unknown", "in no kept event", "malicious", "other answer", "no answer", "blank note"],
)
def test_an_answer_that_cannot_be_set_is_refused(client, recorded, application, path, body, status):
    before = application.classifications.decision(STUCK.id)
    response = client.post(f"/api/classifications/{path}/decision", json=body)
    assert response.status_code == status
    assert application.classifications.decision(STUCK.id) == before
    assert application.classifications.decision("MAL-2026-1") is None


def test_a_refusal_names_what_happened_for_the_page(client, recorded):
    """WEB-01: the page tells each refusal in its own words, by its code (#169)."""
    answer = {"triage": "check_needed"}
    refused = [
        (client.get("/api/classifications/GHSA-none"), "classification_missing"),
        (client.post("/api/classifications/GHSA-none/ask-again"), "classification_missing"),
        (
            client.post("/api/classifications/CVE-2018-1/decision", json=answer),
            "classification_no_event",
        ),
        (
            client.post("/api/classifications/MAL-2026-1/decision", json=answer),
            "classification_by_code",
        ),
        (client.post("/api/classifications/MAL-2026-1/ask-again"), "classification_by_code"),
    ]
    for response, code in refused:
        assert response.json()["code"] == code


def test_asking_again_withdraws_the_answer(client, recorded, application):
    response = client.post("/api/classifications/CVE-2020-1/ask-again")
    assert response.status_code == 204
    assert application.classifications.decision(DECIDED.id) is None
    listed = {item["advisory_id"]: item for item in client.get("/api/classifications").json()}
    assert listed["CVE-2020-1"]["status"] == "not_asked"
    response = client.post("/api/classifications/CVE-2026-2/ask-again")
    assert response.status_code == 204
    shown = client.get("/api/classifications/CVE-2026-2").json()
    assert (shown["status"], shown["attempts"]) == ("not_asked", [])


@pytest.mark.parametrize(
    "path, status", [("GHSA-none", 404), ("MAL-2026-1", 400), ("CVE-2018-1", 204)]
)
def test_asking_again_needs_a_vulnerability_that_can_be_asked(client, recorded, path, status):
    assert client.post(f"/api/classifications/{path}/ask-again").status_code == status


def test_without_an_administrator_nothing_is_decided_but_the_list_is_read(application):
    """Development mode, before `vuln-agent user create-admin`."""
    client = page(application)
    assert client.get("/api/classifications").status_code == 200
    for path, body in (("decision", {"triage": "check_needed"}), ("ask-again", None)):
        response = client.post(f"/api/classifications/CVE-2026-1/{path}", json=body)
        assert response.status_code == 403
        assert "vuln-agent user create-admin" in response.json()["detail"]
        assert response.json()["code"] == "no_admin"


def test_a_page_user_who_is_not_an_administrator_is_refused(
    client, recorded, application, monkeypatch
):
    """The store checks again in its transaction, so a demoted administrator is refused."""
    user = application.users.sign_up("kim")
    application.users.approve(user.id, application.page_user())
    monkeypatch.setattr(application, "page_user", lambda: user.id)
    for path, body in (("decision", {"triage": "check_needed"}), ("ask-again", None)):
        response = client.post(f"/api/classifications/CVE-2026-2/{path}", json=body)
        assert response.status_code == 403
        assert response.json() == {
            "detail": "Only an approved administrator can do this",
            "code": "admin_only",
        }
    with application.database.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM classification_reasks").fetchone() == (0,)


def test_in_production_the_signed_in_administrator_decides(application, recorded):
    users = application.users
    second = users.approve(users.sign_up("lee").id, application.page_user())
    users.set_role(second.id, Role.ADMIN, application.page_user())
    client = page(application, production=True)
    client.cookies.set(SESSION_COOKIE, application.sessions.start(second.id))
    response = client.post(
        "/api/classifications/CVE-2026-2/decision", json={"triage": "check_needed"}
    )
    assert response.json()["decided_by"] == "lee"
    assert application.classifications.decision(STUCK.id).actor_id == second.id


def test_a_change_needs_the_page_header(application, recorded):
    bare = TestClient(create_app(application, hosts=["testserver"], production=False))
    assert bare.post("/api/classifications/CVE-2026-2/ask-again").status_code == 403
    assert bare.get("/api/classifications").status_code == 200


def test_no_tool_of_the_chat_reaches_the_answers():
    """AGT-04: deciding, asking again and reading the history's text are never tools."""
    tools = build_tools(
        create_autospec(ServerStore, instance=True),
        create_autospec(FactCatalog, instance=True),
        create_autospec(CheckStore),
        create_autospec(Scanner, instance=True),
    )
    names = " ".join(tool.name for tool in tools)
    for word in ("classif", "decide", "decision", "ask_again", "triage", "attempt"):
        assert word not in names
