"""AGT-04: administrators hide a result from the alerts until a date, on the page.

It goes straight into the store, never through a conversation or a tool of the model.
"""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from agent.application import Application
from agent.results import CheckResult, Finding, FixStatus, ServerReport, Severity, Status
from agent.servers import Server
from agent.web import create_app

GUARD = {"X-Vuln-Agent": "1"}
AT = datetime(2026, 12, 21, 3, 0, tzinfo=UTC)
FORM = {"kind": "advisory", "target": "CVE-2026-1", "servers": ["web1"], "reason": "No fix yet"}


def finding(server, advisory_id, package, *, malicious=False):
    return Finding(
        server, advisory_id, "Debian:12", package, "1.0", FixStatus.NONE, malicious=malicious
    )


def report(server):
    """What a scan finds on each of the servers. db1 has less."""
    found = [finding(server, "CVE-2026-1", "openssl"), finding(server, "CVE-2026-1", "libssl3")]
    checks = [CheckResult(server, "ports", Status.VULNERABLE, version=1)]
    if server == "web1":
        found.append(finding(server, "MAL-2026-1", "evil", malicious=True))
        checks.append(CheckResult(server, "users", Status.OK, version=1))
    return ServerReport(server, tuple(found), tuple(checks), (), AT)


@pytest.fixture
def application(tmp_path, database, empty_database):
    made = Application(tmp_path, database)
    made.users.create_admin("admin")
    for name in ("db1", "web1"):
        made.servers.add(Server(name, f"{name}.internal", "scan", Path("/key"), "ssh-ed25519 A"))
        made.reports.save(report(name))
    return made


@pytest.fixture
def client(application):
    app = create_app(application, hosts=["testserver"], production=False)
    return TestClient(app, headers=GUARD)


def told(application, server):
    """What the next alert would tell of a server that is as it was when it was last scanned."""
    new = application.reports.only_new(report(server), application.suppressions.for_server(server))
    return [f.advisory_id for f in new.findings] + [r.check for r in new.check_results]


def listed(client):
    results = client.get("/api/suppressions/open-results").json()
    return [(r["target"], r["servers"]) for r in results]


def test_open_results_are_listed_as_an_alert_tells_them(client):
    """Malicious packages, vulnerabilities, checks. What is OK is not in it."""
    assert client.get("/api/suppressions/open-results").json() == [
        {
            "kind": "advisory",
            "target": "MAL-2026-1",
            "malicious": True,
            "packages": ["evil"],
            "servers": ["web1"],
            "severity": None,
            "lowerable": [],
        },
        {
            "kind": "advisory",
            "target": "CVE-2026-1",
            "malicious": False,
            "packages": ["libssl3", "openssl"],
            "servers": ["db1", "web1"],
            "severity": None,
            "lowerable": [],
        },
        {
            "kind": "check",
            "target": "ports",
            "malicious": False,
            "packages": [],
            "servers": ["db1", "web1"],
            "severity": None,
            "lowerable": [],
        },
    ]


def test_a_result_is_hidden_until_it_is_revoked(application, client):
    before = datetime.now(UTC)
    made = client.post("/api/suppressions", json=FORM | {"reason": " No fix yet\n", "days": 30})
    assert made.status_code == 201
    shown = made.json()
    assert (shown["target"], shown["servers"]) == ("CVE-2026-1", ["web1"])
    assert (shown["reason"], shown["created_by"]) == ("No fix yet", "admin")
    lasts = datetime.fromisoformat(shown["expires_at"]) - before
    assert timedelta(days=30) <= lasts < timedelta(days=30, minutes=1)
    assert client.get("/api/suppressions").json() == [shown]
    # It is left to suppress only where it is still told.
    assert listed(client) == [
        ("MAL-2026-1", ["web1"]),
        ("CVE-2026-1", ["db1"]),
        ("ports", ["db1", "web1"]),
    ]
    # The verdict and the record stay as they are.
    assert len(application.reports.open_findings("web1")) == 3

    assert client.post(f"/api/suppressions/{shown['id']}/revoke").status_code == 204
    assert client.get("/api/suppressions").json() == []
    assert ("CVE-2026-1", ["db1", "web1"]) in listed(client)
    # It is still there, so the next scan tells it once more.
    assert told(application, "web1") == ["CVE-2026-1", "CVE-2026-1"]
    assert told(application, "db1") == []
    again = client.post(f"/api/suppressions/{shown['id']}/revoke")
    assert (again.status_code, again.json()["code"]) == (404, "suppression_ended")


def test_a_check_is_hidden_by_its_name(client):
    form = {"kind": "check", "target": "ports", "servers": ["db1", "web1"], "reason": "Firewall"}
    assert client.post("/api/suppressions", json=form | {"days": 90}).status_code == 201
    assert "ports" not in dict(listed(client))


@pytest.mark.parametrize(
    ("changes", "status", "code"),
    [
        ({"days": 91}, 422, None),
        ({"days": 0}, 422, None),
        ({"servers": []}, 422, None),
        ({"kind": "server"}, 422, None),
        ({"reason": " \n"}, 400, "suppression_reason"),
        # Not found there, never found, OK, and not the kind it is.
        ({"target": "MAL-2026-1", "servers": ["db1"]}, 409, "suppression_not_open"),
        ({"target": "CVE-2026-9"}, 409, "suppression_not_open"),
        ({"kind": "check", "target": "users"}, 409, "suppression_not_open"),
        ({"kind": "check"}, 409, "suppression_not_open"),
        ({"servers": ["web1", "10.0.0.5"]}, 409, "suppression_not_open"),
    ],
)
def test_only_what_is_open_is_hidden_with_a_reason_and_for_90_days_at_most(
    client, changes, status, code
):
    refused = client.post("/api/suppressions", json=FORM | {"days": 90} | changes)
    assert (refused.status_code, refused.json().get("code")) == (status, code)
    assert client.get("/api/suppressions").json() == []


def test_a_result_hidden_already_is_not_hidden_twice(client):
    assert client.post("/api/suppressions", json=FORM | {"days": 7}).status_code == 201
    twice = client.post("/api/suppressions", json=FORM | {"days": 90, "servers": ["db1", "web1"]})
    assert twice.json()["code"] == "suppression_not_open"


def test_an_unregistered_server_is_not_listed(application, client):
    client.post("/api/suppressions", json=FORM | {"days": 7})
    application.unregister("web1")
    assert client.get("/api/suppressions").json() == []
    assert listed(client) == [("CVE-2026-1", ["db1"]), ("ports", ["db1"])]


LOWER = {
    "target": "CVE-2026-1",
    "severity": "low",
    "lowered_from": "high",
    "servers": ["web1"],
    "reason": "Not reachable",
    "days": 30,
}


@pytest.fixture
def rated(application):
    """CVE-2026-1 is high on web1 and medium on db1, and CVE-2026-2 is low."""

    def save(server, severity):
        found = [
            Finding(server, name, "Debian:12", "openssl", "1", FixStatus.NONE, severity=rating)
            for name, rating in (("CVE-2026-1", severity), ("CVE-2026-2", Severity.LOW))
        ]
        application.reports.save(ServerReport(server, tuple(found), (), (), AT))

    save("db1", Severity.MEDIUM)
    save("web1", Severity.HIGH)
    return save


def lowerable(client):
    results = client.get("/api/suppressions/open-results").json()
    return {r["target"]: (r["severity"], r["lowerable"]) for r in results}


def test_a_severity_is_lowered_until_it_is_revoked(application, client, rated):
    assert lowerable(client) == {
        "CVE-2026-1": ("high", ["db1", "web1"]),
        "CVE-2026-2": ("low", []),
    }
    made = client.post("/api/suppressions/lowered", json=LOWER)
    assert made.status_code == 201
    shown = made.json()
    assert (shown["severity"], shown["lowered_from"], shown["servers"]) == ("low", "high", ["web1"])
    assert (shown["reason"], shown["created_by"]) == ("Not reachable", "admin")
    assert client.get("/api/suppressions/lowered").json() == [shown]
    # It stays among the results, still told and still able to be hidden.
    assert client.get("/api/suppressions").json() == []
    assert ("CVE-2026-1", ["db1", "web1"]) in listed(client)
    assert lowerable(client)["CVE-2026-1"] == ("medium", ["db1"])
    results = client.get("/api/servers/web1/results").json()["report"]["findings"]
    assert [(f["advisory_id"], f["severity"], f["lowered_from"]) for f in results] == [
        ("CVE-2026-1", "low", "high"),
        ("CVE-2026-2", "low", None),
    ]
    runbooks = client.get("/api/servers/web1/runbooks").json()["vulnerabilities"]
    assert {r["advisory_id"]: r["severity"] for r in runbooks}["CVE-2026-1"] == "low"

    # Rated higher than what the administrator saw, it can be decided on again.
    rated("web1", Severity.CRITICAL)
    assert lowerable(client)["CVE-2026-1"] == ("critical", ["db1", "web1"])
    rated("web1", Severity.HIGH)
    assert client.post(f"/api/suppressions/{shown['id']}/revoke").status_code == 204
    assert client.get("/api/suppressions/lowered").json() == []
    assert lowerable(client)["CVE-2026-1"] == ("high", ["db1", "web1"])


@pytest.mark.parametrize(
    ("changes", "status", "code"),
    [
        ({"days": 91}, 422, None),
        ({"servers": []}, 422, None),
        ({"severity": "none"}, 422, None),
        ({"reason": " "}, 400, "suppression_reason"),
        # Not lower, not what it is rated, not rated above low, not found, and not registered.
        ({"severity": "high"}, 409, "severity_not_lowerable"),
        ({"severity": "critical"}, 409, "severity_not_lowerable"),
        ({"lowered_from": "critical"}, 409, "severity_not_lowerable"),
        ({"target": "CVE-2026-2"}, 409, "severity_not_lowerable"),
        ({"target": "MAL-2026-1"}, 409, "severity_not_lowerable"),
        ({"target": "ports"}, 409, "severity_not_lowerable"),
        ({"servers": ["web1", "10.0.0.5"]}, 409, "severity_not_lowerable"),
    ],
)
def test_only_the_severity_shown_is_lowered(client, rated, changes, status, code):
    refused = client.post("/api/suppressions/lowered", json=LOWER | changes)
    assert (refused.status_code, refused.json().get("code")) == (status, code)
    assert client.get("/api/suppressions/lowered").json() == []
