"""SEC-05: with tracing on, LangSmith gets neither bodies nor error messages."""

import asyncio
import json
from unittest.mock import create_autospec

import pytest
import requests
from langchain_core.messages import AIMessage
from langchain_core.tracers.langchain import get_client
from langgraph.checkpoint.memory import InMemorySaver
from langsmith.run_helpers import tracing_context
from langsmith.utils import get_env_var

from agent.assistant import Assistant, ModelFailureError, Redactor, build_tools
from agent.checks import CheckStore
from agent.probes import FactCatalog
from agent.scan import Scanner
from agent.servers import Server, ServerStore
from agent.tracing import configure_tracing, hide_error, tracing_client

ADDRESS = "10.0.0.1"
# What a file may hold. It must never leave in an error.
SECRET = "root:$6$hash"
SCAN = {"name": "scan_server", "args": {"server": "web1"}, "id": "1"}


class Sent(requests.Session):
    """Keeps every request to LangSmith instead of sending it."""

    def __init__(self) -> None:
        super().__init__()
        self.bodies: list[str] = []

    def request(self, method, url, *args, **kwargs):
        data = kwargs.get("data") or b""
        self.bodies.append(data.decode() if isinstance(data, bytes) else str(data))
        response = requests.Response()
        response.status_code = 200
        response._content = b"{}"
        return response


@pytest.fixture
def sent(monkeypatch):
    """Tracing on, with the hiding settings of .env.example."""
    monkeypatch.setenv("LANGSMITH_HIDE_INPUTS", "true")
    monkeypatch.setenv("LANGSMITH_HIDE_OUTPUTS", "true")
    session = Sent()
    client = tracing_client(
        api_url="http://langsmith.test", api_key="test", session=session, auto_batch_tracing=False
    )
    with tracing_context(enabled=True, client=client, project_name="test"):
        yield session


@pytest.fixture
def assistant(add_model):
    servers = create_autospec(ServerStore, instance=True)
    web1 = Server("web1", ADDRESS, "scan", "/key", "key")
    servers.all.return_value = [web1]
    servers.get.return_value = web1
    facts = create_autospec(FactCatalog, instance=True)
    facts.all.return_value = []
    scanner = create_autospec(Scanner, instance=True)
    # A tool error, as an SSH or file error may read.
    scanner.scan.side_effect = OSError(f"{ADDRESS}: /etc/shadow {SECRET}")
    tools = build_tools(servers, facts, create_autospec(CheckStore, instance=True), scanner)
    model = add_model(
        "a",
        AIMessage("", tool_calls=[SCAN]),
        AIMessage("The scan of web1 failed"),
        # A provider error, as a connection error may read.
        ConnectionError(f"cannot reach {ADDRESS} after reading {SECRET}"),
    )
    return Assistant(model, tools, Redactor(servers), InMemorySaver())


def runs(sent: Sent) -> list[dict]:
    """Every run as LangSmith received it: created, then updated."""
    return [json.loads(body) for body in sent.bodies if body.startswith("{")]


def test_traces_contain_no_contents(sent, assistant):
    """Neither the messages nor the errors reach LangSmith, only that a run failed and how."""
    asyncio.run(assistant.ask("t", f"Is {ADDRESS} safe?"))
    with pytest.raises(ModelFailureError):
        asyncio.run(assistant.ask("t", "Try again"))

    sent_runs = runs(sent)
    assert sent_runs, "the runs were traced"
    everything = "\n".join(sent.bodies)
    for text in (ADDRESS, SECRET, "shadow", "Is web1 safe", "The scan of web1 failed", "Try again"):
        assert text not in everything
    errors = {run["error"] for run in sent_runs if run.get("error")}
    assert {"OSError", "ConnectionError", "ModelFailureError"} <= errors
    assert all(run["inputs"] == {} for run in sent_runs if "inputs" in run)
    assert all(run["outputs"] == {} for run in sent_runs if run.get("outputs") is not None)


def test_error_keeps_only_its_type():
    error = f"OSError('{ADDRESS}: {SECRET}')Traceback (most recent call last):\n  File ..."
    assert hide_error({"error": error}) == {"error": "OSError"}
    assert hide_error({"error": "openai.APIError: denied"}) == {"error": "openai.APIError"}
    assert hide_error({"error": f"({ADDRESS})"}) == {"error": "Error"}


def test_anything_but_an_error_stays_as_it_is():
    """With the hiding off for debugging, inputs and outputs still show."""
    for payload in ({"messages": [ADDRESS]}, {"error": ADDRESS, "other": 1}, {"error": None}):
        assert hide_error(payload) is payload


def test_tracing_off_creates_no_client(monkeypatch, request):
    """.env.example leaves tracing off: nothing connects to LangSmith."""
    monkeypatch.setenv("LANGSMITH_TRACING", "false")
    get_env_var.cache_clear()
    request.addfinalizer(get_env_var.cache_clear)
    created = []
    monkeypatch.setattr("agent.tracing.tracing_client", lambda: created.append(1))
    configure_tracing()
    assert created == []


def test_tracing_on_gives_langchain_the_client_that_hides_errors(monkeypatch, request):
    monkeypatch.setenv("LANGSMITH_TRACING", "true")
    # LangSmith keeps what it read of the environment.
    get_env_var.cache_clear()
    request.addfinalizer(get_env_var.cache_clear)
    # The client LangChain's tracer takes, put back after the test.
    monkeypatch.setattr("langsmith.run_trees._CLIENT", None)
    client = object()
    monkeypatch.setattr("agent.tracing.tracing_client", lambda: client)
    configure_tracing()
    assert get_client() is client


def test_the_client_hides_errors():
    client = tracing_client(
        api_url="http://langsmith.test", api_key="test", session=Sent(), auto_batch_tracing=False
    )
    assert client._hide_run_error(f"OSError('{ADDRESS}')") == "OSError"
