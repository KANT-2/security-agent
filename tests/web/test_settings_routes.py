"""WEB-02, OPS-01: the user stops or receives scheduled scan results on the settings page."""

import asyncio
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from agent.application import Application
from agent.results import Finding, FixStatus, ServerReport
from agent.servers import Server
from agent.web import create_app

GUARD = {"X-Vuln-Agent": "1"}
WEB1 = Server("web1", "10.0.0.1", "scan", Path("/home/admin/.ssh/scan"), "ssh-ed25519 AAAAHOSTKEY")
REPORT = ServerReport(
    "web1", (Finding("web1", "CVE-2024-6387", "Debian:12", "openssh-server", "1", FixStatus.NONE),)
)


@pytest.fixture
def application(tmp_path, database, empty_database, monkeypatch):
    application = Application(tmp_path, database)
    monkeypatch.setattr(application.servers, "all", lambda: [WEB1])
    return application


@pytest.fixture
def admin(application):
    return application.users.create_admin("admin").id


def client(application, channels=()):
    app = create_app(
        application, hosts=["testserver"], scan_hours=3, scan_channels=channels, production=False
    )
    return TestClient(app, headers=GUARD)


def test_without_a_user_there_are_no_settings(application):
    web = client(application)
    assert web.get("/api/settings").status_code == 404
    assert web.post("/api/settings/results", json={"receive": False}).status_code == 404


def test_results_come_to_the_main_conversation_unless_stopped(application, admin):
    web = client(application, ["email"])
    assert web.get("/api/settings").json() == {
        "receive_results": True,
        "others_receive": False,
        "channels": ["email"],
        "interval_hours": 3,
    }
    stopped = web.post("/api/settings/results", json={"receive": False})
    assert stopped.status_code == 200
    assert stopped.json()["receive_results"] is False
    assert web.get("/api/settings").json()["receive_results"] is False

    asyncio.run(application.scheduled_scan.chat.deliver([REPORT]))
    main = application.main_conversations.of(admin)
    assert application.main_conversations.results(main) == []
    # The channel still tells the results, so the scan goes on.
    activity = web.get("/api/chat/main").json()["activity"]
    assert (activity["receiving"], activity["paused"]) == (False, False)

    web.post("/api/settings/results", json={"receive": True})
    assert web.get("/api/settings").json()["receive_results"] is True


def test_with_nobody_receiving_and_no_channel_the_scan_waits(application, admin):
    """OPS-01: the main conversation says so, and when the next scan is due is left out."""
    application.scan_runs.started()
    application.scan_runs.finished()
    web = client(application)
    assert web.get("/api/chat/main").json()["activity"]["next_at"] is not None
    web.post("/api/settings/results", json={"receive": False})
    activity = web.get("/api/chat/main").json()["activity"]
    assert (activity["receiving"], activity["paused"], activity["next_at"]) == (False, True, None)
    assert not application.scheduled_scan.can_tell([])
    web.post("/api/settings/results", json={"receive": True})
    assert application.scheduled_scan.can_tell([])


def test_while_another_user_receives_results_the_scan_goes_on(application, admin):
    """WEB-02: every approved user receives them, so one who stops them does not stop the scan."""
    kim = application.users.approve(application.users.sign_up("kim").id, admin)
    web = client(application)
    assert web.get("/api/settings").json()["others_receive"] is True
    web.post("/api/settings/results", json={"receive": False})
    assert web.get("/api/chat/main").json()["activity"]["paused"] is False
    application.result_deliveries.choose(kim.id, False)
    assert web.get("/api/settings").json()["others_receive"] is False
    assert web.get("/api/chat/main").json()["activity"]["paused"] is True


@pytest.mark.parametrize("body", [{}, {"receive": "maybe"}])
def test_a_choice_must_say_yes_or_no(application, admin, body):
    web = client(application)
    assert web.post("/api/settings/results", json=body).status_code == 422
    assert web.get("/api/settings").json()["receive_results"] is True


def test_a_choice_needs_the_page_header(application, admin):
    """Another site's page cannot stop the results (WEB-01)."""
    web = TestClient(create_app(application, hosts=["testserver"], production=False))
    assert web.post("/api/settings/results", json={"receive": False}).status_code == 403
    assert application.result_deliveries.receives(admin)
