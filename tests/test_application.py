import asyncio
from pathlib import Path

import pytest
from pydantic import BaseModel

from agent.application import Application
from agent.assistant import TASK_TOOLS, TaskBudget, TaskResultKind, TaskSpec
from agent.models import ModelTask
from agent.servers import Server, ServerError


def test_scanning_needs_no_model(tmp_path, database):
    """The environment has no model keys here (CHK-05)."""
    app = Application(tmp_path, database)
    assert app.scanner.servers is app.scheduled_scan.servers is app.servers
    assert app.scanner.collector.catalog is app.facts
    assert app.scanner.snapshots is app.snapshots
    assert app.scanner.evaluator.checks is app.checks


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
    monkeypatch.setattr(
        app.servers, "remove", lambda name, actor: calls.append(("remove", name, actor))
    )
    monkeypatch.setattr(
        app.checks, "forget_server", lambda name, actor: calls.append(("forget", name, actor))
    )
    app.unregister("web1", actor=7)
    # Activations go first, so a server registered later under the name never inherits them, and
    # both record who unregistered it.
    assert calls == [("forget", "web1", 7), ("remove", "web1", 7)]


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
