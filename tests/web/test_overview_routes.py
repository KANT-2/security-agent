"""WEB-01: the administrator's first page, and the packages of one server to fix."""

import asyncio
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from agent.advisories import Advisory, AffectedRange
from agent.application import Application
from agent.results import CheckResult, Finding, FixStatus, ServerReport, Severity, Status
from agent.servers import Server
from agent.web import create_app

AT = datetime(2026, 12, 21, 3, 0, tzinfo=UTC)
FIXES = "/api/servers/web1/fixes"
TOGETHER = "/api/suppressions/together"


@pytest.fixture
def application(tmp_path, database, empty_database):
    made = Application(tmp_path, database)
    made.users.create_admin("admin")
    for name in ("db1", "web1"):
        made.servers.add(Server(name, f"{name}.internal", "scan", Path("/key"), "ssh-ed25519 A"))
    fixed = FixStatus.AVAILABLE
    findings = (
        Finding("web1", "DEBIAN-CVE-2026-1", "Debian:12", "linux", "6.1.1-1", fixed, "6.1.9-1",
                severity=Severity.MEDIUM),
        Finding("web1", "DEBIAN-CVE-2026-2", "Debian:12", "linux", "6.1.1-1", fixed, "6.1.10-1",
                severity=Severity.HIGH),
        Finding("web1", "DEBIAN-CVE-2026-3", "Debian:12", "linux", "6.1.1-1", FixStatus.NONE),
        Finding("web1", "DEBIAN-CVE-2026-4", "Debian:12", "curl", "8", FixStatus.NONE,
                severity=Severity.LOW),
    )  # fmt: skip
    checks = (CheckResult("web1", "ports", Status.VULNERABLE, version=1),)
    made.reports.save(ServerReport("web1", findings, checks, (), AT))
    return made


@pytest.fixture
def client(application):
    app = create_app(application, hosts=["testserver"], production=False)
    return TestClient(app, headers={"X-Vuln-Agent": "1"})


def test_the_first_page_tells_servers_and_what_to_fix_first(client, application):
    read = client.get("/api/overview").json()
    assert [(s["name"], s["to_fix"], s["severity"]) for s in read["servers"]] == [
        ("db1", 0, None),
        ("web1", 3, "high"),
    ]
    assert read["servers"][0]["judged_at"] is None
    assert [(p["package"], p["exploited"]) for p in read["packages"]] == [
        ("kernel", False),
        ("curl", False),
    ]
    assert read["exploited_at"] is None

    application.kev.save(frozenset({"CVE-2026-1"}), AT)
    read = client.get("/api/overview").json()
    assert read["packages"][0]["exploited"] and read["exploited_at"]
    places = client.get("/api/overview/places", params={"package": "kernel"}).json()
    assert [(p["server"], p["advisory_id"]) for p in places] == [("web1", "DEBIAN-CVE-2026-2")]


def test_a_servers_fixes_are_by_package_with_the_runbook_that_takes_all(client):
    read = client.get(FIXES).json()
    kernel, curl = read["packages"]
    assert (kernel["package"], kernel["kernel"], kernel["severity"]) == ("linux", True, "high")
    assert (kernel["fixable"], kernel["fixed_version"], kernel["restart"]) == (
        2,
        "6.1.10-1",
        "reboot",
    )
    assert len(kernel["advisories"]) == len(kernel["records"]) == 3
    assert "DEBIAN-CVE-2026-1" in kernel["records"]
    assert (curl["fixable"], curl["fixed_version"]) == (0, None)
    assert client.get("/api/servers/db1/fixes").json() == {
        "packages": [],
        "unsettled": "not collected",
    }
    assert client.get("/api/servers/nope/fixes").status_code == 400


def test_a_cve_with_two_records_is_one_vulnerability_on_every_page(client, application):
    """PyPI's CVEs have a GHSA and a PYSEC: the pages count the CVE, and ignoring takes both."""

    async def records():
        for cve, fixed in (("CVE-2019-10906", "2.10.1"), ("CVE-2024-22195", "3.1.3")):
            for record in (f"GHSA-{cve[-5:]}", f"PYSEC-{cve[-5:]}"):
                vulnerable = (AffectedRange("0", fixed),)
                yield Advisory(record, "PyPI", "jinja2", vulnerable, aliases=(cve,))

    asyncio.run(application.advisories.replace("PyPI", records(), AT))
    ids = {"GHSA-10906": "2.10.1", "PYSEC-10906": "2.10.1"}
    ids |= {"GHSA-22195": "3.1.3", "PYSEC-22195": "3.1.3"}
    findings = [
        Finding("db1", record, "PyPI", "jinja2", "2.10", FixStatus.AVAILABLE, fixed, "/srv/shop")
        for record, fixed in ids.items()
    ]
    application.reports.save(ServerReport("db1", findings, (), (), AT))

    [jinja2] = [p for p in client.get("/api/overview").json()["packages"] if p["family"] == "PyPI"]
    assert jinja2["vulnerabilities"] == 2
    asked = {"package": "jinja2", "family": "PyPI"}
    [place] = client.get("/api/overview/places", params=asked).json()
    assert place["vulnerabilities"] == 2

    [fix] = client.get("/api/servers/db1/fixes").json()["packages"]
    assert sorted(fix["advisories"]) == ["CVE-2019-10906", "CVE-2024-22195"]
    assert (fix["fixable"], fix["fixed_version"], fix["runbook"]) == (2, "3.1.3", "CVE-2024-22195")
    assert fix["records"] == sorted(ids)

    # The link of either record, as an alert has it, opens the one runbook with one step.
    for advisory in ("CVE-2024-22195", "PYSEC-22195"):
        asked = {"advisory_id": advisory}
        runbook = client.get("/api/servers/db1/runbook", params=asked).json()
        assert [step["package"] for step in runbook["steps"]] == ["jinja2"]

    ignored = {"kind": "advisory", "targets": fix["records"], "server": "db1", "days": 7}
    assert client.post(TOGETHER, json=ignored | {"reason": "Replaced soon"}).status_code == 201
    assert client.get("/api/servers/db1/fixes").json()["packages"] == []
    packages = client.get("/api/overview").json()["packages"]
    assert "jinja2" not in [each["package"] for each in packages]


def test_a_package_is_ignored_on_its_server_by_one_decision_and_back(client, application):
    """AGT-04"""
    [kernel, _] = client.get(FIXES).json()["packages"]
    form = {
        "kind": "advisory",
        "targets": kernel["records"],
        "server": "web1",
        "reason": "Replaced next week",
        "days": 7,
    }
    assert client.post(TOGETHER, json=form | {"reason": " "}).status_code == 400
    assert client.post(TOGETHER, json=form | {"server": "nope"}).status_code == 400
    assert client.post(TOGETHER, json=form | {"targets": ["CVE-9"]}).status_code == 409
    assert client.post(TOGETHER, json=form | {"targets": []}).status_code == 422
    assert client.post(TOGETHER, json=form | {"days": 91}).status_code == 422
    assert application.suppressions.in_force() == []

    made = client.post(TOGETHER, json=form)
    assert (made.status_code, made.json()["count"]) == (201, 3)
    assert [p["package"] for p in client.get(FIXES).json()["packages"]] == ["curl"]
    assert client.post(TOGETHER, json=form).status_code == 409
    listed = client.get("/api/suppressions").json()
    assert {(s["reason"], *s["servers"]) for s in listed} == {("Replaced next week", "web1")}
    # Made at one moment, so the page can show them as the one decision they were.
    assert len({s["created_at"] for s in listed}) == 1

    ids = {"ids": [s["id"] for s in listed]}
    assert client.post("/api/suppressions/revoke", json=ids).status_code == 204
    assert client.post("/api/suppressions/revoke", json=ids).status_code == 204
    assert client.get("/api/suppressions").json() == []
    assert len(client.get(FIXES).json()["packages"]) == 2


def test_a_check_is_ignored_the_same_way(client):
    form = {"kind": "check", "targets": ["ports"], "server": "web1", "reason": "Meant", "days": 7}
    assert client.post(TOGETHER, json=form).status_code == 201
    assert client.get("/api/overview").json()["servers"][1]["to_fix"] == 2
