"""REM-01: an administrator runs a runbook's commands through the same approval, without a model.

Only commands that read run here, on the OpenSSH test server, as the user running the tests.
"""

import time
from dataclasses import replace
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient
from langchain_core.messages import AIMessage

from agent.application import Application
from agent.results import Finding, FixStatus, ServerReport
from agent.web import create_app

GUARD = {"X-Vuln-Agent": "1"}
PASSPHRASE = "a long passphrase"
SERVER = "/api/servers/web1"
CVE = "CVE-2026-1"


@pytest.fixture
def application(tmp_path, database, empty_database, openssh):
    made = Application(tmp_path, database)
    made.users.create_admin("admin")
    made.servers.add(openssh.server(user="scan-only"))
    return made


@pytest.fixture
def client(application):
    app = create_app(application, hosts=["testserver"], production=False)
    with TestClient(app, headers=GUARD) as client:
        yield client


@pytest.fixture
def found(application):
    """Debian's openssl has a fix, and pip's requests has one too."""
    fixed = FixStatus.AVAILABLE
    findings = (
        Finding("web1", CVE, "Debian:12", "openssl", "3.0.1-1", fixed, "3.0.2-1"),
        Finding("web1", "CVE-2026-2", "PyPI", "requests", "2.0", fixed, "2.1", location="/srv/app"),
    )
    application.reports.save(ServerReport("web1", findings, (), (), datetime.now(UTC)))


@pytest.fixture
def work(client, openssh):
    form = {"user": openssh.user, "passphrase": PASSPHRASE}
    made = client.post(f"{SERVER}/work-account", json=form)
    openssh.authorized_keys.write_text(made.json()["authorized_key"] + "\n")
    client.post(f"{SERVER}/work-account/unlock", json={"passphrase": PASSPHRASE})


def _book(client, advisory=CVE):
    read = client.get(f"{SERVER}/runbook", params={"advisory_id": advisory})
    assert read.status_code == 200, read.text
    return read.json()


def _prepare(client, command, advisory=CVE, **changes):
    form = {"advisory_id": advisory, "position": command["position"], "text": command["text"]}
    return client.post(f"{SERVER}/runbook/commands", json=form | changes)


def _of_kind(book, kind):
    return next(c for c in book["steps"][0]["commands"] if c["kind"] == kind)


def test_a_server_never_judged_is_not_said_to_have_nothing(client, application):
    """CHK-04"""
    listed = client.get(f"{SERVER}/runbooks").json()
    assert listed == {"vulnerabilities": [], "unsettled": "not collected"}


def test_vulnerabilities_are_listed_and_their_runbooks_read_without_the_server(client, found):
    listed = client.get(f"{SERVER}/runbooks").json()
    assert {v["advisory_id"]: v["packages"] for v in listed["vulnerabilities"]} == {
        CVE: ["openssl"],
        "CVE-2026-2": ["requests"],
    }
    [step] = _book(client)["steps"]
    assert (step["package"], step["fixed_version"]) == ("openssl", "3.0.2-1")
    assert [c["position"] for c in step["commands"]] == [0, 1, 2, 3]
    assert {c["held"] for c in _book(client, "CVE-2026-2")["steps"][0]["commands"]} == {"project"}


def test_a_prepared_command_runs_only_once_approved_and_is_found_again(
    client, application, found, work
):
    verify = _of_kind(_book(client), "verify")
    made = _prepare(client, verify)
    assert made.status_code == 201, made.text
    command = made.json()
    assert (command["state"], command["from_runbook"]) == ("waiting", True)
    assert (command["command"], command["reason"]) == (verify["text"], f"{CVE}: verify openssl")
    # Preparing it again keeps the one that waits.
    assert _prepare(client, verify).json()["id"] == command["id"]
    assert _of_kind(_book(client), "verify")["latest"]["id"] == command["id"]

    assert client.post(f"/api/commands/{command['id']}/run").status_code == 202
    deadline = time.monotonic() + 20
    while (ended := client.get(f"/api/commands/{command['id']}").json())["state"] == "running":
        assert time.monotonic() < deadline
        time.sleep(0.05)
    assert ended["state"] == "finished"
    assert _of_kind(_book(client), "verify")["latest"]["state"] == "finished"
    # Once it ran, preparing it makes another, which waits for an approval of its own.
    again = _prepare(client, verify).json()
    assert again["id"] != command["id"] and again["state"] == "waiting"


def test_only_a_command_the_runbook_has_now_can_be_prepared(client, application, found, work):
    """The page names a command; it cannot bring one of its own."""
    book = _book(client)
    verify, rollback = _of_kind(book, "verify"), _of_kind(book, "rollback")
    for refused in (
        _prepare(client, verify, text="id"),
        _prepare(client, verify, position=99),
        _prepare(client, verify, position=-1),
        _prepare(client, rollback),
    ):
        assert (refused.status_code, refused.json()["code"]) == (400, "runbook_changed")
    assert _prepare(client, verify, advisory="CVE-2000-1").status_code == 400
    assert application.work_commands.of_server("web1") == []


def test_a_server_without_a_work_account_prepares_nothing(client, found):
    refused = _prepare(client, _of_kind(_book(client), "verify"))
    assert (refused.status_code, refused.json()["code"]) == (400, "work_account_missing")


def test_a_runbook_tells_what_the_fix_touches_and_what_is_not_known(client, found):
    """#209, CHK-04: nothing was simulated and no snapshot is kept, so both say why."""
    effect = _book(client)["steps"][0]["effect"]
    assert (effect["change"], effect["outcome"], effect["untested"]) == (
        "upstream",
        "unknown",
        "not_run",
    )
    assert effect["restart"] == "library users"
    assert [u["reason"] for u in effect["unknowns"]] == ["not collected"]


def test_a_runbook_names_the_other_servers_and_those_not_judged(
    client, application, found, openssh
):
    for name in ("web2", "web3"):
        application.servers.add(replace(openssh.server(user="scan-only"), name=name))
    finding = Finding("web2", CVE, "Debian:12", "openssl", "3.0.0-1", FixStatus.NONE)
    application.reports.save(ServerReport("web2", (finding,), (), (), datetime.now(UTC)))
    book = _book(client)
    assert book["others"] == [
        {"server": "web2", "packages": ["openssl 3.0.0-1"], "fixable": False, "suppressed": False}
    ]
    assert [(s["subject"], s["reason"]) for s in book["not_known"]] == [("web3", "not collected")]
    listed = client.get(f"{SERVER}/runbooks").json()["vulnerabilities"]
    assert all(v["records"] == [v["advisory_id"]] for v in listed)


def _explain(client, advisory=CVE):
    return client.post(f"{SERVER}/runbook/explanation", json={"advisory_id": advisory})


def test_a_model_explains_only_when_asked_and_gets_no_server(client, found, add_model, monkeypatch):
    monkeypatch.setenv("VULN_AGENT_TASK_MODEL", add_model("a", AIMessage("다시 시작하세요.")))
    _book(client)
    assert add_model.sent == []
    assert _explain(client).json() == {"text": "다시 시작하세요.", "note": "", "why": None}
    [sent] = add_model.sent
    text = "\n".join(str(message.content) for message in sent)
    assert "web1" not in text and "apt-get" not in text and '"effects"' in text


def test_without_a_model_the_runbook_stays_and_says_why(client, found, monkeypatch):
    monkeypatch.delenv("VULN_AGENT_TASK_MODEL", raising=False)
    answer = _explain(client).json()
    assert (answer["text"], answer["why"]) == ("", "no_model")
    assert _explain(client, "CVE-2000-1").status_code == 400
