import json
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from langchain_core.messages import AIMessage, HumanMessage

from agent.application import Application
from agent.assistant import PostedResult
from agent.results import Finding, FixStatus, ServerReport
from agent.servers import Server
from agent.web import chat_routes, create_app

GUARD = {"X-Vuln-Agent": "1"}
WEB1 = Server("web1", "10.0.0.1", "scan", Path("/home/admin/.ssh/scan"), "ssh-ed25519 AAAAHOSTKEY")
FINDING = Finding(
    "web1", "CVE-2024-6387", "Debian:12", "openssh-server", "1:9.2p1-2", FixStatus.NONE
)
FOUND = PostedResult((ServerReport("web1", (FINDING,)),), summary="Patch openssh first.")


@pytest.fixture
def application(tmp_path, database, empty_database, monkeypatch):
    application = Application(tmp_path, database)
    monkeypatch.setattr(application.servers, "all", lambda: [WEB1])
    return application


@pytest.fixture
def admin(application):
    return application.users.create_admin("admin").id


def client(application, scan_hours=None):
    app = create_app(application, hosts=["testserver"], scan_hours=scan_hours, production=False)
    return TestClient(app, headers=GUARD)


def events(response):
    parsed = []
    for block in response.text.strip().split("\n\n"):
        fields = dict(line.split(": ", 1) for line in block.splitlines() if ": " in line)
        parsed.append((fields["event"], json.loads(fields["data"])))
    return parsed


def test_without_a_user_there_is_no_main_conversation(application):
    """WEB-01: until there is an administrator, results have nobody to go to."""
    web = client(application)
    assert web.get("/api/chat/main").status_code == 404
    [(event, data)] = events(web.get("/api/chat/main/events"))
    assert event == "error" and "create-admin" in data["detail"]


def test_the_main_conversation_shows_the_scheduled_scans_activity(application, admin):
    """WEB-02: like a dot's activity, what the scheduled scan does, made without a model."""
    off = client(application).get("/api/chat/main").json()
    assert off["latest_result_id"] is None
    assert off["activity"] == {
        "servers": 1,
        "interval_hours": None,
        "running": False,
        "next_at": None,
        "last_started_at": None,
        "last_ended_at": None,
        "last_failure": "",
        "receiving": True,
        "paused": False,
    }
    application.scan_runs.started()
    started = application.scan_runs.latest().started_at
    running = client(application, scan_hours=3).get("/api/chat/main").json()
    assert running["thread_id"] == off["thread_id"]
    assert running["activity"]["running"] is True
    assert running["activity"]["interval_hours"] == 3
    next_at = running["activity"]["next_at"].replace("Z", "+00:00")
    assert next_at == (started + timedelta(hours=3)).isoformat()
    application.scan_runs.failed("OSError")
    failed = client(application, scan_hours=3).get("/api/chat/main").json()["activity"]
    assert (failed["running"], failed["last_failure"]) == (False, "OSError")


def test_a_main_conversation_with_nothing_in_it_is_empty(application, admin):
    web = client(application)
    main = web.get("/api/chat/main").json()["thread_id"]
    assert web.get(f"/api/chat/{main}").json() == {
        "thread_id": main,
        "title": "",
        "entries": [],
        "requests": [],
        "work_server": None,
    }


def test_posted_results_are_in_the_main_conversation_and_only_there(application, admin):
    """WEB-02: a result posted while no page was open is there when one opens."""
    web = client(application)
    main = web.get("/api/chat/main").json()["thread_id"]
    posted = application.main_conversations.post(admin, FOUND, "a:m1")

    assert web.get("/api/chat/main").json()["latest_result_id"] == posted.id
    transcript = web.get(f"/api/chat/{main}").json()
    [entry] = transcript["entries"]
    assert (entry["role"], entry["result_id"]) == ("result", posted.id)
    # The verdicts as code made them, and the model's summary apart from them (AGT-03).
    assert entry["result"]["reports"][0]["findings"][0]["advisory_id"] == "CVE-2024-6387"
    assert entry["result"]["summary"] == "Patch openssh first."
    assert web.get("/api/chat").json() == []


def test_the_main_conversation_cannot_be_deleted(application, admin):
    web = client(application)
    main = web.get("/api/chat/main").json()["thread_id"]
    application.main_conversations.post(admin, FOUND)
    response = web.delete(f"/api/chat/{main}")
    assert response.status_code == 409
    assert len(web.get(f"/api/chat/{main}").json()["entries"]) == 1


def test_a_reply_in_the_main_conversation_gives_the_model_its_results_once(
    application, admin, add_model
):
    """WEB-02: asked what a result means, the agent knows it."""
    web = client(application)
    main = web.get("/api/chat/main").json()["thread_id"]
    application.main_conversations.post(admin, FOUND)
    model = add_model("a", AIMessage("openssh lets attackers in"), AIMessage("Yes"))

    web.post(f"/api/chat/{main}/messages", json={"model": model, "text": "What does it mean?"})
    *_, given, asked = add_model.sent[0]
    assert "CVE-2024-6387" in given.text and asked.content == "What does it mean?"
    assert "Patch openssh first." not in given.text

    web.post(f"/api/chat/{main}/messages", json={"model": model, "text": "Is it urgent?"})
    given_again = [m for m in add_model.sent[1] if isinstance(m, HumanMessage)]
    assert [m.text.count("CVE-2024-6387") for m in given_again] == [1, 0, 0]

    roles = [entry["role"] for entry in web.get(f"/api/chat/{main}").json()["entries"]]
    assert roles == ["result", "user", "agent", "user", "agent"]


def test_results_are_not_given_to_other_conversations(application, admin, add_model):
    web = client(application)
    application.main_conversations.post(admin, FOUND)
    model = add_model("a", AIMessage("Hi"))
    web.post("/api/chat/other/messages", json={"model": model, "text": "Hello"})
    assert "CVE-2024-6387" not in json.dumps([m.text for m in add_model.sent[0]])


def test_an_open_page_is_told_of_a_new_result_without_reloading(application, admin, monkeypatch):
    """WEB-02: the stream tells at once, then again when a scheduled scan posts."""
    looks = []

    async def pause(seconds):
        looks.append(seconds)
        if len(looks) == 1:
            application.main_conversations.post(admin, FOUND)
        return len(looks) < 3

    monkeypatch.setattr(chat_routes, "_pause", pause)
    received = events(client(application).get("/api/chat/main/events"))

    # Nothing changed between the second and third look, so it is told twice.
    assert [event for event, _ in received] == ["main", "main"]
    first, second = (data for _, data in received)
    assert first["latest_result_id"] is None
    assert second["latest_result_id"] is not None
    assert second["thread_id"] == first["thread_id"]
    assert looks == [chat_routes.POLL_SECONDS] * 3
