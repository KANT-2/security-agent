import asyncio
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import BaseModel

from agent.advisories import advisory_store, nvd_store
from agent.application import Application
from agent.assistant import TASK_TOOLS, TaskBudget, TaskResultKind, TaskSpec
from agent.checks import Author, Check
from agent.models import ModelTask
from agent.probes import FactSpec, FactType
from agent.results import Status, Unknown, UnknownReason
from agent.servers import Server, ServerError
from agent.snapshots import Snapshot


def test_scanning_needs_no_model(tmp_path, database):
    """The environment has no model keys here (CHK-05)."""
    app = Application(tmp_path, database)
    assert app.scanner.servers is app.scheduled_scan.servers is app.servers
    assert app.scanner.collector.catalog is app.facts
    assert app.scanner.snapshots is app.snapshots
    assert app.scanner.evaluator.checks is app.checks


def test_classifying_reads_the_data_the_servers_were_matched_against(tmp_path, database):
    """AGT-05, #108: NVD's records too, or what NVD found would silently not be asked about."""
    app = Application(tmp_path, database)
    job = app.classification_job()
    assert (job.advisories, job.nvd) == (app.advisories, app.nvd)
    assert job.writer is not None and job.writer.checks is app.checks


def test_a_scan_saves_osv_data_while_nvd_data_is_written(tmp_path, database, monkeypatch):
    """#108: the first NVD write takes minutes, longer than a write of the OSV data waits."""
    for module in (advisory_store, nvd_store):
        monkeypatch.setattr(module, "LOCK_TIMEOUT_SECONDS", 0.1)
    app = Application(tmp_path, database)
    now = datetime(2026, 12, 21, tzinfo=UTC)

    async def no_records():
        return
        yield

    def files():
        # NVD's transaction is open here, as while it reads its files.
        asyncio.run(app.advisories.merge_releases(["Debian:12"], no_records(), now))
        return
        yield

    app.nvd.write(files(), now, wipe=False)
    assert app.advisories.updated_at("Debian:12") == now
    assert app.nvd.state() is not None


def test_saved_check_is_judged_by_the_check_language(
    tmp_path, database, empty_database, interpreter
):
    """CHK-03, SRV-04: from the catalog, the saved check and the stored snapshot to a report."""
    app = Application(tmp_path, database)
    app.servers.add(Server("web1", "web1.internal", "scan", Path("/key"), "ssh-ed25519 AAAA"))
    app.facts.add(FactSpec("telnet.open", "tcp", "23", FactType.BOOLEAN, key="open"))
    app.checks.save(Check("telnet", 'fact("telnet.open")', Author.ADMIN))
    app.checks.save(Check("typo", 'fact("telnet.opened")', Author.ADMIN))
    app.snapshots.save(Snapshot("web1", datetime.now(UTC), facts={"telnet.open": True}))

    report = app.scanner.evaluator.evaluate(app.snapshots.latest("web1"))

    telnet, typo = report.check_results
    assert (telnet.check, telnet.status, telnet.version) == ("telnet", Status.VULNERABLE, 1)
    # A check that cannot run takes nothing else of the report with it (CHK-04).
    assert typo.unknown == Unknown(
        "typo",
        UnknownReason.CHECK_FAILED,
        "Line 1, column 1: There is no fact telnet.opened in the catalog",
    )
    # The same data and the same server give the same report every time (AGT-03).
    for _ in range(5):
        assert app.scanner.evaluator.evaluate(app.snapshots.latest("web1")) == report


def test_server_is_not_saved_if_its_key_is_rejected(tmp_path, database, monkeypatch):
    def reject(path):
        raise ServerError("Other users can read the key")

    monkeypatch.setattr("agent.application.check_key_file", reject)
    app = Application(tmp_path, database)
    monkeypatch.setattr(app.servers, "add", lambda server, actor: pytest.fail("saved"))
    with pytest.raises(ServerError, match="read the key"):
        app.register(Server("web1", "web1.internal", "scan", Path("/key"), "ssh-ed25519 AAAA"))


def test_unregistered_server_loses_its_activations(tmp_path, database, monkeypatch):
    app = Application(tmp_path, database)
    calls = []
    server = Server("web1", "web1.internal", "scan", Path("/key"), "ssh-ed25519 AAAA")
    monkeypatch.setattr(app.servers, "get", lambda name: server)
    monkeypatch.setattr(
        app.servers, "remove", lambda name, actor: calls.append(("remove", name, actor))
    )
    monkeypatch.setattr(
        app.checks, "forget_server", lambda name, actor: calls.append(("forget", name, actor))
    )
    monkeypatch.setattr(app.keys, "remove", lambda key_path: calls.append(("key", key_path)))
    app.unregister("web1", actor=7)
    # Activations go first, so a server registered later under the name never inherits them, and
    # both record who unregistered it. The key goes last (#115).
    assert calls == [("forget", "web1", 7), ("remove", "web1", 7), ("key", Path("/key"))]


def test_conversations_build_assistants_of_the_chosen_model(tmp_path, database, monkeypatch):
    app = Application(tmp_path, database)
    built = []
    monkeypatch.setattr(
        app, "assistant", lambda model, saver, effort: built.append((model, saver, effort))
    )
    checkpointer = object()
    conversations = app.conversations(checkpointer)
    conversations.start("a:x", "1").close()
    conversations.start("a:x", "2").close()
    conversations.start("a:x", "3", "high").close()
    assert built == [("a:x", checkpointer, None), ("a:x", checkpointer, "high")]


class Answer(BaseModel):
    text: str


SPEC = TaskSpec(ModelTask.EXPLAIN, "Explain.", Answer)


def test_tasks_call_no_model_until_one_is_set(tmp_path, database):
    agent = Application(tmp_path, database).task_agent()
    assert asyncio.run(agent.run(SPEC, "x")).kind is TaskResultKind.NO_MODEL


def test_task_agent_has_the_set_model_and_timeout_and_only_task_tools(
    tmp_path, database, monkeypatch, add_model
):
    monkeypatch.setenv("VULN_AGENT_TASK_MODEL", add_model("a"))
    monkeypatch.setenv("VULN_AGENT_TASK_TIMEOUT", "20")
    budget = TaskBudget(100)
    agent = Application(tmp_path, database).task_agent(budget)
    assert agent.spec == "a:model"
    assert add_model.created == [{"timeout": 20}]
    assert set(agent._tools) == TASK_TOOLS
    assert agent._budget is budget


@pytest.mark.parametrize("timeout", ["soon", "0"])
def test_task_setting_that_cannot_be_used_makes_each_run_an_error(
    tmp_path, database, monkeypatch, add_model, timeout
):
    """AGT-05: a mistyped setting does not stop the automatic work that asks for the agent."""
    monkeypatch.setenv("VULN_AGENT_TASK_MODEL", add_model("a"))
    monkeypatch.setenv("VULN_AGENT_TASK_TIMEOUT", timeout)
    agent = Application(tmp_path, database).task_agent()
    result = asyncio.run(agent.run(SPEC, "x"))
    assert result.kind is TaskResultKind.ERROR
    assert "VULN_AGENT_TASK_TIMEOUT" in result.detail
    assert add_model.created == [] and add_model.sent == []


def test_no_model_is_told_before_a_setting_that_cannot_be_used(tmp_path, database, monkeypatch):
    monkeypatch.setenv("VULN_AGENT_TASK_TIMEOUT", "soon")
    agent = Application(tmp_path, database).task_agent()
    assert asyncio.run(agent.run(SPEC, "x")).kind is TaskResultKind.NO_MODEL
