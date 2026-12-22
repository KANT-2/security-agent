import json
import logging
from datetime import datetime
from pathlib import Path
from unittest.mock import create_autospec
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient
from langchain_core.messages import AIMessage
from langgraph.checkpoint.memory import InMemorySaver

from agent.access import RootDecision, RootGrantStore, RootRequest
from agent.application import Application
from agent.assistant import MessageRole
from agent.checks import (
    Activation,
    ActivationState,
    Author,
    Check,
    CheckExample,
    CheckStore,
    CheckTrial,
)
from agent.models import PROVIDERS
from agent.probes import FactCatalog, FactError, FactSpec, FactType
from agent.results import CheckResult, Status
from agent.servers import Server, ServerError
from agent.snapshots import Snapshot
from agent.storage import DatabaseError
from agent.users import UserStore
from agent.web import create_app
from agent.web.go_address_filter import GoAddressFilter

GUARD = {"X-Vuln-Agent": "1"}
END = ("end", {"reports": [], "stop_reason": "", "contradicts": False})
DATABASE_UNAVAILABLE = {
    "detail": "Could not reach the database. Try again later.",
    "code": "database_unavailable",
}
WEB1 = Server("web1", "10.0.0.1", "scan", Path("/home/admin/.ssh/scan"), "ssh-ed25519 AAAAHOSTKEY")


@pytest.fixture
def application(tmp_path, database, monkeypatch):
    application = Application(tmp_path, database)
    monkeypatch.setattr(application.servers, "all", lambda: [WEB1])
    monkeypatch.setattr(application.servers, "get", lambda name: _get(name))
    return application


@pytest.fixture
def client(application):
    return TestClient(
        create_app(application, hosts=["testserver"], production=False), headers=GUARD
    )


def events(response):
    """Parse a server-sent event stream into (event, data) pairs."""
    assert response.headers["content-type"].startswith("text/event-stream")
    parsed = []
    for block in response.text.strip().split("\n\n"):
        fields = dict(line.split(": ", 1) for line in block.splitlines() if ": " in line)
        parsed.append((fields["event"], json.loads(fields["data"])))
    return parsed


def test_reply_is_streamed_as_events(client, add_model):
    """WEB-01: text arrives in pieces, and the stream always ends with end."""
    model = add_model("a", AIMessage("Hello there"))
    response = client.post("/api/chat/t1/messages", json={"model": model, "text": "Hi"})
    received = events(response)
    assert [data["text"] for event, data in received if event == "text"] == ["Hello", " ", "there"]
    assert received[-1] == END


def test_model_failure_lets_the_user_pick_another_model(client, add_model):
    """MDL-04: the failure is reported, and the same conversation can be retried."""
    first = add_model("a", AIMessage("Hello"), TimeoutError("too slow"))
    client.post("/api/chat/t1/messages", json={"model": first, "text": "Hi"})
    response = client.post("/api/chat/t1/messages", json={"model": first, "text": "Scan web1"})
    assert events(response)[-2:] == [
        ("model_failure", {"kind": "error", "reason": "TimeoutError: too slow"}),
        END,
    ]

    second = add_model("b", AIMessage("Done"))
    received = events(client.post("/api/chat/t1/retry", json={"model": second}))
    assert received == [("text", {"text": "Done"}), END]


def test_picked_reasoning_effort_reaches_the_model(client, add_model):
    """MDL-01: the level the user picked is used, and none is sent unless one is picked."""
    model = add_model("a", AIMessage("Hello"), TimeoutError("too slow"))
    client.post("/api/chat/t1/messages", json={"model": model, "text": "Hi"})
    client.post("/api/chat/t1/messages", json={"model": model, "effort": "high", "text": "Hi"})
    other = add_model("b", AIMessage("Again"))
    response = client.post("/api/chat/t1/retry", json={"model": other, "effort": "low"})
    assert events(response)[-1] == END
    assert add_model.efforts == [None, "high", "low"]

    body = {"model": model, "effort": "max", "text": "Hi"}
    received = events(client.post("/api/chat/t1/messages", json=body))
    assert received[-1][0] == "error"
    assert "takes reasoning effort low, high" in received[-1][1]["detail"]


def test_unknown_model_is_an_error_event(client):
    response = client.post("/api/chat/t1/messages", json={"model": "nope:x", "text": "Hi"})
    [(event, data)] = events(response)
    assert event == "error" and data["code"] == "model_unavailable"


def test_conversation_ids_are_made_by_the_server(client):
    first, second = (client.post("/api/chat").json()["id"] for _ in range(2))
    assert first != second and len(first) == 32


def test_activation_request_comes_with_its_id(client, add_model, checks):
    call = {"name": "request_activation", "args": {"name": "ports", "version": 2}}
    model = add_model("a", AIMessage("", tool_calls=[{**call, "id": "1"}]))
    received = events(client.post("/api/chat/t1/messages", json={"model": model, "text": "Hi"}))
    assert [event for event, _ in received] == ["tool_start", "activation_request", "end"]
    [request] = received[1][1]["requests"]
    assert request.pop("id")
    assert request == {
        "type": "activation",
        "check": "ports",
        "version": 2,
        "source": "v2",
    }


def test_tool_end_says_how_the_call_ended(client, add_model):
    """The screen tells a result from a failure, and still gets no result itself (SEC-06)."""
    calls = [
        {"name": "list_servers", "args": {}, "id": "1"},
        {"name": "run_check", "args": {"name": "nope", "server": "web1"}, "id": "2"},
    ]
    model = add_model("a", AIMessage("", tool_calls=calls), AIMessage("Done"))
    received = events(client.post("/api/chat/t1/messages", json={"model": model, "text": "Hi"}))
    ended = sorted((data["tool"], data) for event, data in received if event == "tool_end")
    assert [data for _, data in ended] == [
        {"tool": "list_servers", "outcome": "done"},
        {"tool": "run_check", "outcome": "failed"},
    ]


def test_turn_of_a_busy_conversation_is_refused(application, add_model, monkeypatch):
    """#48: a second tab cannot run the same conversation while a turn is still going."""
    model = add_model("a", AIMessage("unused"))
    conversations = Application.conversations(application, InMemorySaver())
    monkeypatch.setattr(application, "conversations", lambda checkpointer: conversations)
    client = TestClient(
        create_app(application, hosts=["testserver"], production=False), headers=GUARD
    )
    running = conversations.start(model, "t1")
    received = events(client.post("/api/chat/t1/messages", json={"model": model, "text": "Hi"}))
    assert [event for event, _ in received] == ["error"]
    assert "still answering" in received[0][1]["detail"]
    running.close()


class UnreachableCheckpointer(InMemorySaver):
    """As when the database goes away while the web server runs."""

    async def aget_tuple(self, config):
        raise DatabaseError("Could not use the stored conversations (OperationalError)")

    async def alist(self, config, **kwargs):
        raise DatabaseError("Could not use the stored conversations (OperationalError)")
        yield

    async def adelete_thread(self, thread_id):
        raise DatabaseError("Could not use the stored conversations (OperationalError)")


def test_database_error_during_a_turn_is_an_error_event(application, add_model, caplog):
    """#46: the browser is told, instead of the stream breaking off. The cause stays in the log."""
    app = create_app(
        application, hosts=["testserver"], checkpointer=UnreachableCheckpointer(), production=False
    )
    client = TestClient(app, headers=GUARD)
    model = add_model("a", AIMessage("unused"))
    received = events(client.post("/api/chat/t1/messages", json={"model": model, "text": "Hi"}))
    assert received == [("error", DATABASE_UNAVAILABLE)]
    assert "OperationalError" in caplog.text


@pytest.mark.parametrize(
    ("method", "path"), [("GET", "/api/chat"), ("GET", "/api/chat/t1"), ("DELETE", "/api/chat/t1")]
)
def test_database_error_answers_503(application, caplog, method, path):
    app = create_app(
        application, hosts=["testserver"], checkpointer=UnreachableCheckpointer(), production=False
    )
    response = TestClient(app, headers=GUARD).request(method, path)
    assert response.status_code == 503
    assert response.json() == DATABASE_UNAVAILABLE
    assert "OperationalError" in caplog.text


def test_conversation_with_a_running_turn_is_not_deleted(application, add_model, monkeypatch):
    """#46: the turn's next checkpoint would bring the deleted conversation back."""
    model = add_model("a", AIMessage("Hello"))
    conversations = Application.conversations(application, InMemorySaver())
    monkeypatch.setattr(application, "conversations", lambda checkpointer: conversations)
    client = TestClient(
        create_app(application, hosts=["testserver"], production=False), headers=GUARD
    )
    client.post("/api/chat/t1/messages", json={"model": model, "text": "Hi"})
    running = conversations.start(model, "t1")
    response = client.delete("/api/chat/t1")
    assert response.status_code == 409
    assert "still answering" in response.json()["detail"]
    running.close()
    assert client.delete("/api/chat/t1").status_code == 204


def test_changes_need_the_header(application):
    """CSRF: another site can send a form, but not a custom header."""
    client = TestClient(create_app(application, hosts=["testserver"], production=False))
    assert client.post("/api/checks/ports/2/dismiss").status_code == 403
    assert client.get("/api/servers").status_code == 200


def test_other_host_names_are_refused(application):
    """A site that points its own name at this computer cannot reach the app."""
    client = TestClient(create_app(application, production=False), headers=GUARD)
    refused = client.get("/api/servers", headers={"Host": "attacker.example:8000"})
    assert refused.status_code == 400
    assert "--allow-host attacker.example" in refused.text
    for host in ("127.0.0.1:8000", "localhost", "LOCALHOST:5173"):
        assert client.get("/api/servers", headers={"Host": host}).status_code == 200


def test_trusted_proxy_name_can_be_allowed(application):
    """VS Code port forwarding may bring its own host name."""
    hosts = ["127.0.0.1", "localhost", "abc-8000.devtunnels.ms"]
    client = TestClient(create_app(application, hosts=hosts, production=False), headers=GUARD)
    assert client.get("/api/servers", headers={"Host": "abc-8000.devtunnels.ms"}).status_code == 200


def test_browser_gets_no_keys(client, monkeypatch):
    """WEB-01: neither model API keys nor SSH keys reach the browser."""
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test-123")
    servers = client.get("/api/servers")
    models = client.get("/api/models")
    assert servers.json() == [
        {
            "name": "web1",
            "user": "scan",
            "address": "10.0.0.1",
            "port": 22,
            "authorized_key": None,
            "sshd_logins": None,
            "sshd_settings": None,
            "containers": None,
            "libraries": None,
        }
    ]
    for text in ("sk-ant-test-123", ".ssh/scan", "HOSTKEY"):
        assert text not in servers.text + models.text
    assert models.json()[0]["destination"] == "Anthropic"


def test_only_configured_models_are_offered(client, monkeypatch):
    """MDL-01: a provider without its setting is not in the list."""
    assert client.get("/api/models").json() == []
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test-123")
    monkeypatch.setenv("OPENAI_COMPATIBLE_BASE_URL", "http://llm.internal:8000/v1")
    monkeypatch.setenv("OPENAI_COMPATIBLE_MODELS", "qwen3:8b")
    models = client.get("/api/models").json()
    assert {m["provider"] for m in models} == {"anthropic", "openai_compatible"}
    opus = next(m for m in models if m["id"] == "anthropic:claude-opus-5-5")
    assert (opus["name"], opus["provider_label"]) == ("Claude Opus 5.5", "Anthropic")
    assert models[-1] == {
        "id": "openai_compatible:qwen3:8b",
        "available": True,
        "name": "qwen3:8b",
        "provider": "openai_compatible",
        "provider_label": "OpenAI-compatible server",
        "destination": "llm.internal:8000",
        "efforts": [],
        "default_effort": None,
    }
    # Effort levels are LangChain's, so updating LangChain updates them.
    profile = PROVIDERS["anthropic"].profile("claude-opus-5-5")
    assert opus["efforts"] == profile["reasoning_effort_levels"]


def test_conversations_are_listed_read_and_deleted(client, add_model):
    model = add_model("a", AIMessage("Hello there"))
    client.post("/api/chat/t1/messages", json={"model": model, "text": "Is web1 safe?"})
    [summary] = client.get("/api/chat").json()
    assert (summary["thread_id"], summary["title"]) == ("t1", "Is web1 safe?")
    transcript = client.get("/api/chat/t1").json()
    assert [entry["role"] for entry in transcript["entries"]] == ["user", "agent"]
    assert transcript["entries"][1]["parts"][0]["text"] == "Hello there"

    assert client.delete("/api/chat/t1", headers={"X-Vuln-Agent": ""}).status_code == 403
    assert client.delete("/api/chat/t1").status_code == 204
    assert client.get("/api/chat/t1").status_code == 404
    assert client.get("/api/chat").json() == []


def test_deleting_a_conversation_archives_its_record(client, application, add_model):
    """#69: the record is hidden from its user and kept, as the app cannot delete it."""
    user = UserStore(application.database).sign_up(f"user-{uuid4().hex}").id
    thread = uuid4().hex
    record = application.conversation_records.start(user, thread, "Is web1 safe?")
    model = add_model("a", AIMessage("Hello there"))
    client.post(f"/api/chat/{thread}/messages", json={"model": model, "text": "Is web1 safe?"})

    assert client.delete(f"/api/chat/{thread}").status_code == 204
    archived = application.conversation_records.get(thread)
    assert (archived.id, archived.archived_at is not None) == (record.id, True)


def test_turns_are_kept_for_the_first_administrator(application, add_model, empty_database):
    """#69, #47: until sign-in is decided, the page stands for the first administrator (WEB-01)."""
    admin = application.users.create_admin("admin")
    application.preferences.set(admin.id, "language", "ko")
    client = TestClient(
        create_app(application, hosts=["testserver"], production=False), headers=GUARD
    )
    model = add_model("a", AIMessage("Hello there"))
    thread = uuid4().hex
    client.post(f"/api/chat/{thread}/messages", json={"model": model, "text": "Is web1 safe?"})

    record = application.conversation_records.get(thread)
    assert (record.user_id, record.title) == (admin.id, "Is web1 safe?")
    stored = application.conversation_records.messages(record.id)
    assert [(m.role, m.content) for m in stored] == [
        (MessageRole.USER, "Is web1 safe?"),
        (MessageRole.ASSISTANT, "Hello there"),
    ]
    # The administrator's answer settings reach the model, as a signed-in user's would.
    [first_call] = add_model.sent
    assert any("language=ko" in str(message.content) for message in first_call)


def test_without_an_administrator_turns_are_kept_but_not_recorded(
    client, application, add_model, empty_database
):
    """#46, #69: the conversation stays for the page, with no record and no answer settings."""
    model = add_model("a", AIMessage("Hello there"))
    thread = uuid4().hex
    sent = client.post(f"/api/chat/{thread}/messages", json={"model": model, "text": "Hi"})
    assert events(sent)[-1] == END
    assert application.conversation_records.get(thread) is None
    assert [s["thread_id"] for s in client.get("/api/chat").json()] == [thread]
    [first_call] = add_model.sent
    assert not any("<memory>\n" in str(message.content) for message in first_call)


@pytest.fixture
def checks(application, monkeypatch):
    store = create_autospec(CheckStore, instance=True)
    store.get.side_effect = lambda name, version: Check(name, f"v{version}", Author.MODEL, version)
    store.activation.return_value = Activation(ActivationState.ACTIVE, ("web1",))
    store.in_use_before.return_value = None
    example = Snapshot("example", _now(), facts={"sshd.port": 22})
    store.examples.return_value = [CheckExample(Status.VULNERABLE, example)]
    monkeypatch.setattr(application, "checks", store)
    return store


def test_check_is_shown_with_the_version_in_use_and_examples(application, checks):
    """SRV-04: version 4 is compared with version 1, which it replaces, not with the draft 3."""
    checks.in_use_before.return_value = Check("ports", "v1", Author.MODEL, 1)
    client = TestClient(
        create_app(application, hosts=["testserver"], production=False), headers=GUARD
    )
    detail = client.get("/api/checks/ports/4").json()
    checks.in_use_before.assert_called_once_with("ports", 4)
    assert detail["source"] == "v4"
    assert detail["replaces"] == {
        "version": 1,
        "source": "v1",
        "advisories": [],
        "servers": ["web1"],
    }
    assert detail["examples"] == [
        {"expected": "vulnerable", "facts": {"sshd.port": 22}, "packages": [], "octal": []}
    ]
    assert detail["activation"] == "active on web1"


def test_check_that_replaces_none_says_so_and_names_unusual_characters(application, checks):
    checks.get.side_effect = lambda name, version: Check(name, 'x == "\u0430"', Author.MODEL, 2)
    client = TestClient(
        create_app(application, hosts=["testserver"], production=False), headers=GUARD
    )
    detail = client.get("/api/checks/ports/2").json()
    assert detail["replaces"] is None
    assert detail["unusual_characters"] == [
        {"line": 1, "character": "\u0430", "code": "U+0430", "name": "CYRILLIC SMALL LETTER A"}
    ]


def test_permission_bits_are_marked_for_the_screen_to_show_in_octal(
    application, checks, monkeypatch
):
    facts = create_autospec(FactCatalog, instance=True)
    facts.all.return_value = [
        FactSpec("shadow.mode", "file", "/etc/shadow", FactType.NUMBER, key="mode")
    ]
    monkeypatch.setattr(application, "facts", facts)
    example = Snapshot("example", _now(), facts={"shadow.mode": 0o644, "sshd.port": 22})
    checks.examples.return_value = [CheckExample(Status.VULNERABLE, example)]
    client = TestClient(
        create_app(application, hosts=["testserver"], production=False), headers=GUARD
    )
    [shown] = client.get("/api/checks/ports/2").json()["examples"]
    assert (shown["facts"]["shadow.mode"], shown["octal"]) == (420, ["shadow.mode"])


@pytest.mark.parametrize(("body", "server"), [({"server": "web1"}, "web1"), ({}, None)])
def test_check_is_activated_on_one_server_or_all(application, checks, body, server):
    """SRV-04: the administrator's decision goes to the store, not through the conversation."""
    client = TestClient(
        create_app(application, hosts=["testserver"], production=False), headers=GUARD
    )
    assert client.post("/api/checks/ports/2/activate", json=body).status_code == 200
    checks.activate.assert_called_once_with("ports", 2, server, actor=None)


def test_draft_is_tried_on_a_server_before_it_is_activated(
    application, add_model, empty_database, monkeypatch, fact_language
):
    """SRV-04: the store refuses it until an administrator saw a verdict, which comes from the
    latest snapshot and stays on the page."""
    application.servers.add(Server("web1", "web1.internal", "scan", Path("/key"), "ssh-ed25519 A"))
    monkeypatch.setattr(application.facts, "all", lambda: [PORT_23])
    monkeypatch.setattr(application.scanner.evaluator, "_language", fact_language)
    example = CheckExample(
        Status.VULNERABLE, Snapshot("example", _now(), facts={PORT_23.name: True})
    )
    draft = Check("telnet", f"{PORT_23.name} == True", Author.MODEL)
    application.checks.save(draft, [example])
    client = TestClient(
        create_app(application, hosts=["testserver"], production=False), headers=GUARD
    )
    base = "/api/checks/telnet/1"
    assert client.get(f"{base}/trials").json() == {"needed": True, "trials": []}

    # Never collected: there is nothing to see, so it does not count.
    unseen = client.post(f"{base}/try", json={"server": "web1"}).json()
    assert (unseen["result"]["status"], unseen["tried_at"]) == ("unknown", None)
    refused = client.post(f"{base}/activate", json={"server": "web1"})
    assert (refused.status_code, refused.json()["code"]) == (400, "check_not_tried")
    assert application.checks.active_for("web1") == []

    taken = _now()
    application.snapshots.save(Snapshot("web1", taken, facts={PORT_23.name: True}))
    seen = client.post(f"{base}/try", json={"server": "web1"}).json()
    assert (seen["result"]["status"], seen["applies"]) == ("vulnerable", True)
    assert datetime.fromisoformat(seen["collected_at"]) == taken
    assert client.get(f"{base}/trials").json() == {"needed": False, "trials": [seen]}
    assert client.post(f"{base}/activate", json={"server": "web1"}).status_code == 200
    assert [check.name for check in application.checks.active_for("web1")] == ["telnet"]

    unknown = client.post(f"{base}/try", json={"server": "10.0.0.9"})
    assert (unknown.status_code, unknown.json()) == (400, {"detail": "Unknown server '10.0.0.9'"})


def test_drafts_wait_in_a_list_until_one_is_decided_on(application, empty_database):
    """SRV-04, AGT-05: without its source and without saying on which servers, which come with the
    check itself. Deciding takes it off the list."""
    application.servers.add(Server("web1", "web1.internal", "scan", Path("/key"), "ssh-ed25519 A"))
    example = CheckExample(Status.VULNERABLE, Snapshot("example", _now()))
    draft = Check("auto-CVE-2026-1", "secret", Author.MODEL, advisories=("CVE-2026-1",))
    saved = application.checks.save(draft, [example])
    result = CheckResult("web1", saved.name, Status.VULNERABLE, version=1)
    application.checks.save_trial(CheckTrial(result, collected_at=_now(), by_code=True))
    client = TestClient(
        create_app(application, hosts=["testserver"], production=False), headers=GUARD
    )
    [shown] = client.get("/api/checks/drafts").json()
    assert datetime.fromisoformat(shown.pop("written_at")) <= _now()
    assert shown == {
        "name": "auto-CVE-2026-1",
        "version": 1,
        "advisories": ["CVE-2026-1"],
        "written_by": None,
        "needed": True,
        "verdicts": {"vulnerable": 1},
    }
    assert client.post("/api/checks/auto-CVE-2026-1/1/dismiss").status_code == 200
    assert client.get("/api/checks/drafts").json() == []


def test_checks_in_use_are_listed_and_turned_off(application, empty_database):
    """SRV-04: a version turned off everywhere is a draft again, and waits with the others."""
    for name in ("db1", "web1"):
        host = f"{name}.internal"
        application.servers.add(Server(name, host, "scan", Path("/key"), "ssh-ed25519 A"))
    example = CheckExample(Status.VULNERABLE, Snapshot("example", _now()))
    draft = Check("telnet", "secret", Author.MODEL, advisories=("CVE-2026-1",))
    application.checks.save(draft, [example])
    result = CheckResult("web1", "telnet", Status.VULNERABLE, version=1)
    application.checks.save_trial(CheckTrial(result, collected_at=_now()))
    application.checks.activate("telnet", 1)
    client = TestClient(
        create_app(application, hosts=["testserver"], production=False), headers=GUARD
    )
    shown = {
        "name": "telnet",
        "version": 1,
        "author": "model",
        "advisories": ["CVE-2026-1"],
        "servers": ["db1", "web1"],
        "found_on": [],
        "replaced": {},
    }
    assert client.get("/api/checks/in-use").json() == [shown]
    base = "/api/checks/telnet/1"
    assert client.post(f"{base}/deactivate", json={"server": "web1"}).status_code == 200
    assert client.get("/api/checks/in-use").json() == [shown | {"servers": ["db1"]}]
    assert client.get("/api/checks/drafts").json() == []
    assert client.post(f"{base}/deactivate", json={}).status_code == 200
    assert client.get("/api/checks/in-use").json() == []
    [waiting] = client.get("/api/checks/drafts").json()
    assert (waiting["name"], waiting["needed"]) == ("telnet", False)


def test_checks_of_all_servers_are_listed_for_a_new_server(application, checks):
    """SRV-04: the page asks about them when a server is registered. Listing applies none."""
    checks.activated_on_all_servers.return_value = [Check("ports", "v2", Author.MODEL, 2)]
    client = TestClient(
        create_app(application, hosts=["testserver"], production=False), headers=GUARD
    )
    assert client.get("/api/checks/all-servers").json() == [
        {"name": "ports", "version": 2, "author": "model", "activation": "active on web1"}
    ]
    checks.activate.assert_not_called()


def test_unregistered_server_cannot_be_named(application, checks):
    client = TestClient(
        create_app(application, hosts=["testserver"], production=False), headers=GUARD
    )
    response = client.post("/api/checks/ports/2/activate", json={"server": "10.0.0.9"})
    assert (response.status_code, response.json()) == (400, {"detail": "Unknown server '10.0.0.9'"})
    checks.activate.assert_not_called()


PASSWORDS = FactSpec(
    "sshd.password_authentication", "file", "/etc/ssh/sshd_config", FactType.BOOLEAN
)
PORT_23 = FactSpec("port.23.open", "tcp", "23", FactType.BOOLEAN)


@pytest.fixture
def grants(application, monkeypatch):
    store = create_autospec(RootGrantStore, instance=True)
    monkeypatch.setattr(application, "grants", store)
    facts = create_autospec(FactCatalog, instance=True)
    known = {spec.name: spec for spec in (PASSWORDS, PORT_23)}
    facts.get.side_effect = lambda name: known.get(name) or _raise(FactError(f"Unknown {name}"))
    monkeypatch.setattr(application, "facts", facts)
    return store


def test_root_decision_is_saved_for_the_file_the_catalog_reads(client, grants):
    """SRV-05: the user's decision goes to the store, and the browser never names a path."""
    path = "/api/servers/web1/root/sshd.password_authentication"
    response = client.post(path, json={"decision": "always", "path": "/etc/shadow"})
    assert response.json() == {
        "server": "web1",
        "fact": "sshd.password_authentication",
        "path": "/etc/ssh/sshd_config",
        "decision": "always",
    }
    request = RootRequest("web1", "sshd.password_authentication", "/etc/ssh/sshd_config")
    grants.decide.assert_called_once_with(request, RootDecision.ALWAYS, actor=None)


@pytest.mark.parametrize(
    ("path", "detail"),
    [
        ("/api/servers/10.0.0.9/root/sshd.password_authentication", "Unknown server '10.0.0.9'"),
        ("/api/servers/web1/root/etc.shadow", "Unknown etc.shadow"),
        ("/api/servers/web1/root/port.23.open", "port.23.open is not read from a file"),
    ],
)
def test_root_decision_names_a_registered_server_and_a_file_of_the_catalog(
    client, grants, path, detail
):
    response = client.post(path, json={"decision": "once"})
    assert (response.status_code, response.json()) == (400, {"detail": detail})
    grants.decide.assert_not_called()


def test_root_decision_is_one_of_three_and_needs_the_header(client, grants):
    path = "/api/servers/web1/root/sshd.password_authentication"
    assert client.post(path, json={"decision": "root shell"}).status_code == 422
    assert (
        client.post(path, json={"decision": "once"}, headers={"X-Vuln-Agent": ""}).status_code
        == 403
    )
    grants.decide.assert_not_called()


def test_unfinished_parts_answer_501(client, application, monkeypatch):
    monkeypatch.setattr(application.checks, "all", _not_implemented)
    assert client.get("/api/checks").status_code == 501


def _not_implemented():
    raise NotImplementedError


def test_built_frontend_is_served(application, tmp_path):
    built = tmp_path / "dist"
    built.mkdir()
    (built / "index.html").write_text("<title>vuln-agent</title>")
    client = TestClient(
        create_app(application, frontend=built, hosts=["testserver"], production=False)
    )
    assert "vuln-agent" in client.get("/").text


def test_go_serves_the_page_without_repeating_the_address(application, tmp_path):
    # #133: links in answers lead to /go/<address>, a page that warns before leaving.
    built = tmp_path / "dist"
    built.mkdir()
    (built / "index.html").write_text("<title>vuln-agent</title>")
    client = TestClient(
        create_app(application, frontend=built, hosts=["testserver"], production=False)
    )
    response = client.get("/go/https://attacker.example/c.png?d=web1")
    assert response.status_code == 200
    assert response.text == "<title>vuln-agent</title>"
    assert "content-security-policy" in response.headers


def test_web_app_hides_go_addresses_in_the_access_log_once(application):
    access = logging.getLogger("uvicorn.access")
    create_app(application, production=False)
    create_app(application, production=False)
    assert sum(isinstance(known, GoAddressFilter) for known in access.filters) == 1


def test_pages_load_nothing_from_other_addresses(application, tmp_path):
    # #133: an address in a model's answer must not be requested by showing it.
    built = tmp_path / "dist"
    built.mkdir()
    (built / "index.html").write_text("<title>vuln-agent</title>")
    client = TestClient(
        create_app(application, frontend=built, hosts=["testserver"], production=False)
    )
    page, missing, refused = (
        client.get("/"),
        client.get("/api/nothing"),
        client.post("/api/servers"),
    )
    assert (page.status_code, missing.status_code, refused.status_code) == (200, 404, 403)
    for response in (page, missing, refused):
        policy = response.headers["content-security-policy"]
        directives = dict(part.strip().split(" ", 1) for part in policy.split(";"))
        assert directives["default-src"] == "'self'"
        assert directives["img-src"] == "'self' data:"
        assert directives["font-src"] == "'self' data:"
        # Another site cannot show the page in a frame and lead a click onto its buttons.
        assert directives["frame-ancestors"] == "'none'"
        assert directives["form-action"] == "'self'"


@pytest.mark.parametrize("header", ["X-Forwarded-For", "X-Real-IP", "Forwarded"])
def test_development_mode_refuses_requests_a_proxy_passed_on(application, header):
    """WEB-01: nobody signs in there, and a proxy may name this computer as the host."""
    passed_on = {"Host": "127.0.0.1:8000", header: "203.0.113.7"}
    local = {"Host": "127.0.0.1:8000"}

    def status(headers, **options):
        return TestClient(create_app(application, **options)).get("/api/auth", headers=headers)

    assert status(passed_on, production=False).status_code == 403
    assert status(local, production=False).status_code == 200
    # A name let in with --allow-host is the administrator's choice, and production signs in.
    chosen = ("127.0.0.1", "abc-8000.devtunnels.ms")
    assert status(passed_on, production=False, hosts=chosen).status_code == 200
    assert status(passed_on, production=True).status_code == 200


def test_a_body_over_the_limit_is_refused_before_it_is_read_whole(application):
    client = TestClient(create_app(application, hosts=["testserver"]), headers=GUARD)
    form = b'{"login": "' + b"a" * (1024 * 1024) + b'"}'
    declared = client.post("/api/auth/enroll", content=form)
    read = []

    def chunks():
        for start in range(0, 64 * 1024 * 1024, 64 * 1024):
            read.append(start)
            yield b"a" * 64 * 1024

    chunked = client.post("/api/auth/enroll", content=chunks())
    for refused in (declared, chunked):
        assert (refused.status_code, refused.json()["code"]) == (413, "body_too_large")
    login = "a" * 1000
    assert client.post("/api/auth/enroll", json={"login": login}).status_code == 200


def _get(name):
    if name != "web1":
        raise ServerError(f"Unknown server {name!r}")
    return WEB1


def _now():
    from datetime import UTC, datetime

    return datetime.now(UTC)


def test_openai_list_is_shared_and_unlisted_models_cannot_start_turns(application, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "test")
    allowed, missing = PROVIDERS["openai"].models()[:2]
    calls = []

    async def lookup(client, path):
        calls.append(path)
        return httpx.Response(
            200, request=httpx.Request("GET", path), json={"data": [{"id": allowed.id}]}
        )

    monkeypatch.setattr(httpx.AsyncClient, "get", lookup)
    with TestClient(
        create_app(application, hosts=["testserver"], production=False), headers=GUARD
    ) as client:
        for _ in range(2):
            models = {m["id"]: m["available"] for m in client.get("/api/models").json()}
            assert models[f"openai:{allowed.id}"] is True
            assert models[f"openai:{missing.id}"] is False
        reply = client.post(
            "/api/chat/t1/messages", json={"model": f"openai:{missing.id}", "text": "Hello"}
        )
        assert events(reply)[0][0] == "error"
        assert "unavailable" in events(reply)[0][1]["detail"]
        assert calls == ["/v1/models"]


def _raise(error):
    raise error


def test_a_model_the_picker_does_not_offer_is_never_called(client, add_model):
    """MDL-01: a browser cannot name a model of a configured provider that is not in its list."""
    provider = add_model("a", AIMessage("Hello")).partition(":")[0]
    form = {"model": f"{provider}:dearer", "text": "Hi"}
    [(event, data)] = events(client.post("/api/chat/t1/messages", json=form))
    assert (event, data["code"]) == ("error", "model_unavailable")
    assert add_model.sent == []
