"""SEC-05: what tracing sends to LangSmith, caught on this computer. Nothing is sent anywhere."""

import asyncio
from unittest.mock import create_autospec

import langsmith
import pytest
import requests
from langchain_core.messages import AIMessage
from langchain_core.tracers.langchain import wait_for_all_tracers
from langgraph.checkpoint.memory import InMemorySaver
from langsmith.run_trees import get_cached_client
from langsmith.schemas import LangSmithInfo
from langsmith.utils import get_env_var, get_tracer_project
from requests.adapters import BaseAdapter

from agent.assistant import Assistant, Redactor, build_tools, configure_tracing, tracing
from agent.assistant.tracing import error_type_only
from agent.checks import Author, Check, CheckStore
from agent.probes import FactCatalog
from agent.results import Finding, FixStatus, ServerReport
from agent.scan import Scanner
from agent.servers import Server, ServerStore

SERVER = Server("web1", "10.0.0.7", "scan", "/keys/scan", "ssh-ed25519 AAAA")
QUESTION = "Is web1 open to the zebra advisory?"
FINDING = Finding(
    "web1", "CVE-2099-0001", "Debian:12", "openssh-server", "1:9.2p1-2", FixStatus.AVAILABLE, "2"
)
# What a failing read might put in its message: the address and a line of a file.
FAILURE = RuntimeError("could not reach 10.0.0.7: PasswordAuthentication yes # hunter2")


class Capture(BaseAdapter):
    """Answers every request to LangSmith with an empty success, and keeps its body."""

    def __init__(self):
        super().__init__()
        self.bodies = []

    def send(self, request, **kwargs):
        body = request.body or b""
        if hasattr(body, "read"):
            body = body.read()
        self.bodies.append(body.encode() if isinstance(body, str) else bytes(body))
        response = requests.Response()
        response.status_code = 200
        response._content = b"{}"
        response.headers["Content-Type"] = "application/json"
        response.request, response.url = request, request.url
        return response

    def close(self):
        pass


@pytest.fixture
def traced(monkeypatch):
    """Turn tracing on as a user would, with no hiding setting: run `traced(**env)` first."""
    for name in ("LANGSMITH_HIDE_INPUTS", "LANGSMITH_HIDE_OUTPUTS", "LANGCHAIN_TRACING_V2"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("LANGSMITH_TRACING", "true")
    monkeypatch.setenv("LANGSMITH_API_KEY", "not-a-key")
    monkeypatch.setenv("LANGSMITH_ENDPOINT", "http://langsmith.test")
    monkeypatch.setenv("LANGSMITH_PROJECT", "tests")
    capture = Capture()

    made = tracing.tracing_client

    def capturing():
        # Info given, so the client asks nothing before its adapters are replaced.
        client = made(info=LangSmithInfo())
        client.session.mount("http://", capture)
        client.session.mount("https://", capture)
        return client

    monkeypatch.setattr(tracing, "tracing_client", capturing)

    def start(**env):
        for name, value in env.items():
            monkeypatch.setenv(name, value)
        get_env_var.cache_clear()
        get_tracer_project.cache_clear()
        configure_tracing()
        assert get_cached_client().session.get_adapter("http://x") is capture
        return capture

    yield start
    wait_for_all_tracers()
    langsmith.configure(client=None)
    monkeypatch.undo()
    get_env_var.cache_clear()
    get_tracer_project.cache_clear()


def converse(add_model):
    """A turn that scans web1, finds an advisory, and runs a check whose read fails."""
    servers = create_autospec(ServerStore, instance=True)
    servers.get.return_value = SERVER
    servers.all.return_value = [SERVER]
    facts = create_autospec(FactCatalog, instance=True)
    facts.all.return_value = []
    checks = create_autospec(CheckStore, instance=True)
    checks.get.return_value = Check("ports", "source", Author.MODEL, 1)
    scanner = create_autospec(Scanner, instance=True)
    scanner.scan.return_value = [ServerReport("web1", findings=(FINDING,))]
    scanner.root_requests.return_value = []
    scanner.check_report.side_effect = FAILURE
    calls = [
        {"name": "scan_server", "args": {"server": "web1"}, "id": "1"},
        {"name": "run_check", "args": {"name": "ports", "server": "web1"}, "id": "2"},
    ]
    model = add_model(
        "a",
        AIMessage("", tool_calls=calls[:1]),
        AIMessage("", tool_calls=calls[1:]),
        AIMessage("web1 has CVE-2099-0001."),
    )
    tools = build_tools(servers, facts, checks, scanner)
    assistant = Assistant(model, tools, Redactor(servers), InMemorySaver())
    assert asyncio.run(assistant.ask("t", QUESTION)).text == "web1 has CVE-2099-0001."
    wait_for_all_tracers()


def test_traces_contain_no_contents(traced, add_model):
    """With tracing on, neither messages nor errors contain addresses or file contents."""
    capture = traced()
    converse(add_model)
    sent = b"\n".join(capture.bodies)
    # The runs were sent, with the error's type.
    assert b"scan_server" in sent and b"run_check" in sent
    assert b"RuntimeError" in sent
    for content in (b"zebra", b"CVE-2099-0001", b"10.0.0.7", b"hunter2", b"PasswordAuthentication"):
        assert content not in sent


def test_errors_are_hidden_even_when_debugging(traced, add_model):
    """A user may choose to see outputs, or inputs. Errors still keep only their type.

    Inputs stay hidden here: shown, LangSmith reads them through, and the fake model's replies
    are an iterator that reading uses up.
    """
    capture = traced(LANGSMITH_HIDE_OUTPUTS="false")
    converse(add_model)
    sent = b"\n".join(capture.bodies)
    assert b"CVE-2099-0001" in sent
    for content in (b"10.0.0.7", b"hunter2", b"PasswordAuthentication"):
        assert content not in sent


def test_tracing_off_configures_nothing(monkeypatch):
    monkeypatch.setenv("LANGSMITH_TRACING", "false")
    monkeypatch.delenv("LANGCHAIN_TRACING_V2", raising=False)
    get_env_var.cache_clear()
    try:
        configure_tracing()
        assert langsmith.run_trees._CLIENT is None
    finally:
        get_env_var.cache_clear()


@pytest.mark.parametrize(
    ("error", "kept"),
    [
        ("RuntimeError('10.0.0.7')\n\nTraceback ...", "RuntimeError"),
        ("httpx.ConnectError('x')", "httpx.ConnectError"),
        ("hunter2", "error"),
    ],
)
def test_only_the_type_of_an_error_is_kept(error, kept):
    assert error_type_only({"error": error}) == {"error": kept}
    shown = {"messages": ["hello"]}
    assert error_type_only(shown) is shown
