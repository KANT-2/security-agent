"""#209: starting a scan from the servers page and following it."""

import time
from datetime import UTC, datetime
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from agent.access import OperatingSystem, RootRequest
from agent.application import Application
from agent.packages import Inventory, Package
from agent.probes import FactSpec, FactType
from agent.results import CheckResult, ServerReport, Status, Unknown, UnknownReason
from agent.scan import scheduled_scan
from agent.snapshots import Snapshot
from agent.storage import Database
from agent.web import create_app

GUARD = {"X-Vuln-Agent": "1"}


@pytest.fixture
def database(postgres):
    with Database(postgres.app_url, max_size=6) as database:
        yield database


@pytest.fixture
def application(tmp_path, database, empty_database, monkeypatch):
    """With web1 registered and a collector that gives one vulnerable check."""
    application = Application(tmp_path, database)
    application.users.create_admin("admin")
    application.register_with_new_key("web1", "192.0.2.1", "scan", "ssh-ed25519 AAAA")
    scanner = application.scanner

    async def judge(snapshot):
        result = CheckResult(snapshot.server, "telnet_open", Status.VULNERABLE, "", None, 1)
        return ServerReport(snapshot.server, check_results=(result,))

    collected = AsyncMock(side_effect=lambda name: Snapshot(name, None))
    monkeypatch.setattr(scanner, "collect_now", collected)
    monkeypatch.setattr(scanner, "judge", judge)
    monkeypatch.setattr(
        scanner, "root_requests", lambda name: [RootRequest(name, "sudoers", "/etc/sudoers")]
    )
    return application


@pytest.fixture
def send_all(monkeypatch):
    sender = AsyncMock(return_value=[])
    monkeypatch.setattr(scheduled_scan, "send_all", sender)
    return sender


@pytest.fixture
def client(application):
    app = create_app(application, hosts=["testserver"], production=False, scan_channels=["console"])
    # One event loop for all requests, as in the web server: the scan goes on between them.
    with TestClient(app, headers=GUARD) as client:
        yield client


def _ended(client):
    for _ in range(200):
        scan = client.get("/api/servers/web1/scan").json()
        if scan["state"] != "running":
            return scan
        time.sleep(0.05)
    raise AssertionError("The scan did not end")


def test_an_administrator_scans_a_server_and_sees_the_result(client, send_all):
    assert client.get("/api/servers/web1/scan").json() is None
    started = client.post("/api/servers/web1/scan")
    assert started.status_code == 202
    assert started.json()["started_by"] == "admin"

    scan = _ended(client)
    assert (scan["state"], scan["verdict"], scan["failure"]) == ("finished", "vulnerable", None)
    assert scan["stage"] is None
    assert scan["report"]["check_results"][0]["check"] == "telnet_open"
    assert scan["root_files"] == [{"fact": "sudoers", "path": "/etc/sudoers"}]
    # The channels of the scheduled scan are told too.
    assert send_all.await_args.args[0] == ["console"]


def test_a_failed_scan_tells_only_the_errors_type(client, application):
    application.scanner.collect_now.side_effect = RuntimeError("secret at 192.0.2.1")
    client.post("/api/servers/web1/scan")
    scan = _ended(client)
    assert (scan["state"], scan["failure"], scan["report"]) == ("failed", "RuntimeError", None)
    assert scan["root_files"] == []


def test_a_scan_without_an_end_is_not_shown_as_running(client, application, send_all):
    application.server_scans.log.started(uuid4(), "web1", actor=None)
    scan = client.get("/api/servers/web1/scan").json()
    assert (scan["state"], scan["verdict"]) == ("lost", None)


def test_the_result_is_gone_after_a_restart_but_the_verdict_stays(
    client, application, database, tmp_path, send_all
):
    client.post("/api/servers/web1/scan")
    _ended(client)
    again = Application(tmp_path, database)
    app = create_app(again, hosts=["testserver"], production=False)
    scan = TestClient(app, headers=GUARD).get("/api/servers/web1/scan").json()
    assert (scan["state"], scan["verdict"], scan["report"]) == ("finished", "vulnerable", None)


def test_a_server_that_is_not_registered_is_refused(client):
    for method in ("GET", "POST"):
        refused = client.request(method, "/api/servers/nope/scan")
        assert refused.status_code == 400
        assert refused.json()["code"] == "server_missing"


def test_the_history_and_the_stored_results_show_the_scan(client, send_all):
    assert client.get("/api/servers/web1/results").json() == {"judged_at": None, "report": None}
    assert client.get("/api/servers/web1/history").json()["scans"] == []
    client.post("/api/servers/web1/scan")
    _ended(client)

    stored = client.get("/api/servers/web1/results").json()
    assert stored["judged_at"] is not None
    assert stored["report"]["check_results"][0]["check"] == "telnet_open"
    history = client.get("/api/servers/web1/history").json()
    [scan] = history["scans"]
    assert (scan["manual"], scan["started_by"], scan["verdict"]) == (True, "admin", "vulnerable")
    assert [change["name"] for change in scan["changes"]] == ["telnet_open@1"]
    earlier = client.get("/api/servers/web1/history", params={"before": scan["at"]}).json()
    assert (earlier["scans"], earlier["before"]) == ([], None)
    # A time without a zone could mean another moment.
    naive = client.get("/api/servers/web1/history", params={"before": "2026-12-22T00:00:00"})
    assert naive.status_code == 422


def test_an_unregistered_server_has_no_history(client):
    for path in ("results", "history", "collected"):
        refused = client.get(f"/api/servers/nope/{path}")
        assert refused.json()["code"] == "server_missing"


def test_what_was_collected_is_shown_with_why_the_rest_is_not(client, application):
    """CHK-06, CHK-04: every accepted fact has a value or a reason, and nothing connects."""
    empty = client.get("/api/servers/web1/collected").json()
    assert (empty["collected_at"], empty["facts"]) == (None, [])

    for spec in (
        FactSpec("file.shadow.mode", "file", "/etc/shadow", FactType.NUMBER, "mode", root=True),
        FactSpec("ssh.kind", "tcp", "22", FactType.TEXT, "product", reason="What answers"),
        FactSpec(
            "sshd.permit_root_login",
            "sshd",
            "",
            FactType.CHOICE,
            "permitrootlogin",
            ("yes", "no"),
            root=True,
        ),
        FactSpec("vsftpd.running", "service", "vsftpd", FactType.BOOLEAN, "running"),
    ):
        application.facts.add(spec)
    packages = (Package("Debian:12", "openssl", "3"), Package("Debian:12", "bash", "5"))
    snapshot = Snapshot(
        "web1",
        datetime.now(UTC),
        OperatingSystem("debian", "12", "Debian 12", "6.1.0-21-amd64"),
        Inventory((*packages, Package("npm", "left-pad", "1.0.0", "/srv/app"))),
        {"file.shadow.mode": 0o640, "ssh.kind": "OpenSSH"},
        {"sshd.permit_root_login": Unknown("sshd", UnknownReason.ROOT_REQUIRED, "no rule")},
    )
    application.snapshots.save(snapshot)
    shown = client.get("/api/servers/web1/collected").json()
    assert (shown["system"], shown["kernel"]) == ("Debian 12", "6.1.0-21-amd64")
    assert shown["packages"] == {"Debian:12": 2, "npm": 1}
    facts = {fact["name"]: fact for fact in shown["facts"]}
    assert len(facts) == len(application.facts.all())
    assert all((fact["value"] is None) == (fact["missing"] is not None) for fact in facts.values())
    assert (facts["file.shadow.mode"]["value"], facts["file.shadow.mode"]["octal"]) == (416, True)
    root = facts["sshd.permit_root_login"]
    assert (root["missing"], root["detail"], root["root"]) == ("root required", "no rule", True)
    # Accepted since, so the snapshot knows nothing of it.
    assert facts["vsftpd.running"]["missing"] == "not collected"
