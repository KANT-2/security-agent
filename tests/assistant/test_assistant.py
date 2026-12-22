import asyncio
import json
import logging
from dataclasses import dataclass
from unittest.mock import create_autospec

import pytest
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.tools import tool
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command

from agent.access import RootRequest
from agent.assistant import (
    Assistant,
    EventKind,
    FailureKind,
    ModelFailureError,
    Redactor,
    StreamEvent,
    build_tools,
)
from agent.assistant import tools as tools_module
from agent.assistant.compaction_middleware import CompactionMiddleware
from agent.assistant.model_calls_middleware import ModelCallsMiddleware
from agent.assistant.post_hook import PostHook
from agent.assistant.pre_decision import PreDecision
from agent.assistant.pre_hook import PreHook
from agent.assistant.prompt_builder import PromptBuilder
from agent.assistant.registry import POST_HOOKS, PRE_HOOKS
from agent.assistant.reply import Reply
from agent.assistant.run_log_hook import RunLogHook
from agent.assistant.summary_prompt import SUMMARY_PROMPT
from agent.assistant.system_prompt import TOOL_RULES
from agent.assistant.system_prompt_middleware import SUMMARY_MOVED
from agent.assistant.task_outcome import TaskOutcome
from agent.assistant.tool_outcome import EMPTY_RESULT, ToolOutcome
from agent.checks import Activation, ActivationState, Author, Check, CheckError, CheckStore
from agent.models import ModelTask, create_task_model
from agent.probes import FactCatalog
from agent.results import CheckResult, ServerReport, Status
from agent.scan import Scanner
from agent.servers import Server, ServerStore
from agent.storage import DatabaseError
from agent.users import PreferenceStore

CHECK = Check("ports", "source", Author.MODEL, version=2)
# A refusal as langchain-anthropic reports it.
REFUSAL = AIMessage(
    "",
    response_metadata={
        "model_provider": "anthropic",
        "stop_reason": "refusal",
        "normalized_finish_reason": "refusal",
        "stop_details": {"category": "cyber", "explanation": None, "type": "refusal"},
    },
)
REQUEST = AIMessage(
    "",
    tool_calls=[
        {
            "name": "request_activation",
            "args": {"name": "ports", "version": 2},
            "id": "1",
        }
    ],
)


@pytest.fixture
def checks():
    store = create_autospec(CheckStore, instance=True)
    store.get.return_value = CHECK
    store.activation.return_value = Activation()
    return store


@pytest.fixture
def scanner():
    scanner = create_autospec(Scanner, instance=True)
    scanner.root_requests.return_value = []
    return scanner


@pytest.fixture
def start(checks, scanner, monkeypatch):
    """Start an assistant. All of them share one checkpointer."""
    servers = create_autospec(ServerStore, instance=True)
    servers.get.side_effect = lambda name: Server(name, "10.0.0.1", "scan", "/key", "key")
    servers.all.return_value = [Server("web1", "10.0.0.1", "scan", "/key", "key")]
    redactor = Redactor(servers)
    facts = create_autospec(FactCatalog, instance=True)
    facts.all.return_value = []
    tools = build_tools(servers, facts, checks, scanner)
    checkpointer = InMemorySaver()
    return lambda model, effort=None, extra=(): Assistant(
        model, [*tools, *extra], redactor, checkpointer, effort
    )


def test_everything_sent_to_the_model_is_redacted(start, add_model):
    reply = asyncio.run(start(add_model("a", AIMessage("Hello"))).ask("t", "Is 10.0.0.1 safe?"))
    assert reply.text == "Hello"
    [messages] = add_model.sent
    assert [m.content for m in messages if isinstance(m, HumanMessage)] == ["Is web1 safe?"]


def test_activation_request_waits_for_the_administrator(start, checks, add_model):
    assistant = start(add_model("a", REQUEST, AIMessage("Still a draft")))
    reply = asyncio.run(assistant.ask("t", "Activate the ports check"))
    [request] = reply.activation_requests
    assert request.pop("id"), "the screen answers each request by its id"
    assert request == {
        "type": "activation",
        "check": "ports",
        "version": 2,
        "source": "source",
    }
    checks.get.assert_called_with("ports", 2)

    # Resuming is not an activation: the decision is read from the store.
    assert asyncio.run(assistant.resume("t")).text == "Still a draft"
    assert add_model.sent[-1][-1].content == "ports version 2: draft"
    checks.activate.assert_not_called()


def test_model_learns_what_the_administrator_decided(start, checks, add_model):
    assistant = start(add_model("a", REQUEST, AIMessage("Active on web1")))
    asyncio.run(assistant.ask("t", "Activate the ports check"))

    checks.activation.return_value = Activation(ActivationState.ACTIVE, ("web1",))
    assert asyncio.run(assistant.resume("t")).text == "Active on web1"
    assert add_model.sent[-1][-1].content == "ports version 2: active on web1"


def test_several_activation_requests_in_one_turn(start, checks, add_model):
    checks.get.side_effect = lambda name, version: Check(name, "source", Author.MODEL, version)
    calls = [
        {"name": "request_activation", "args": {"name": n, "version": 1}, "id": n}
        for n in ("ports", "banner")
    ]
    assistant = start(add_model("a", AIMessage("", tool_calls=calls), AIMessage("Both drafts")))

    reply = asyncio.run(assistant.ask("t", "Activate both"))
    assert [request["check"] for request in reply.activation_requests] == ["ports", "banner"]

    assert asyncio.run(assistant.resume("t")).text == "Both drafts"
    assert [m.content for m in add_model.sent[-1][-2:]] == [
        "ports version 1: draft",
        "banner version 1: draft",
    ]


SCAN = AIMessage("", tool_calls=[{"name": "scan_server", "args": {"server": "web1"}, "id": "1"}])
ROOT = RootRequest("web1", "sshd.password_authentication", "/etc/ssh/sshd_config")


@pytest.fixture
def scanned(scanner, monkeypatch):
    """Scans of web1 give an empty report. Set root_requests to what each scan leaves unread."""
    monkeypatch.setattr(tools_module, "format_report", lambda report: f"{report.server}: done")
    scanner.scan.side_effect = lambda names, **kwargs: [ServerReport(name) for name in names]
    return scanner


def test_user_decides_on_root_before_the_report(start, scanned, add_model):
    """SRV-05: the files come from the catalog, and the server is collected again after."""
    scanned.root_requests.side_effect = [[ROOT], []]
    assistant = start(add_model("a", SCAN, AIMessage("Read as root")))

    reply = asyncio.run(assistant.ask("t", "Check web1"))
    [request] = reply.activation_requests
    assert request.pop("id")
    assert request == {
        "type": "root",
        "server": "web1",
        "files": [{"fact": "sshd.password_authentication", "path": "/etc/ssh/sshd_config"}],
    }
    assert scanned.scan.call_count == 1
    assert add_model.sent[-1][-1].content == "Check web1", "the model has no report yet"

    # Resuming is no decision: the decisions were saved through the server API (SEC-06).
    assert asyncio.run(assistant.resume("t")).text == "Read as root"
    assert scanned.scan.call_count == 2
    assert add_model.sent[-1][-1].content == "web1: done"


def test_no_request_to_the_model_holds_a_registered_address(start, scanned, add_model, monkeypatch):
    """SEC-04: not the user's words, the prompt or a tool result."""
    monkeypatch.setattr(PromptBuilder, "build", lambda self, **_: "Servers: 10.0.0.1")
    monkeypatch.setattr(tools_module, "format_report", lambda report: "10.0.0.1: port 23 open")
    assistant = start(add_model("a", SCAN, AIMessage("Close it")))

    asyncio.run(assistant.ask("t", "Check 10.0.0.1 please"))

    assert len(add_model.sent) == 2
    assert "10.0.0.1" not in str(add_model.sent)
    assert add_model.sent[-1][-1].content == "web1: port 23 open"


def test_root_request_left_undecided_is_not_asked_again_in_the_same_turn(start, scanned, add_model):
    scanned.root_requests.return_value = [ROOT]
    assistant = start(add_model("a", SCAN, AIMessage("Still unknown")))
    asyncio.run(assistant.ask("t", "Check web1"))

    reply = asyncio.run(assistant.resume("t"))
    assert (reply.text, reply.activation_requests) == ("Still unknown", ())


def test_root_and_activation_requests_keep_the_order_of_their_calls(
    start, scanned, checks, add_model
):
    scanned.root_requests.return_value = [ROOT]
    calls = [
        {
            "name": "request_activation",
            "args": {"name": "ports", "version": 2},
            "id": "1",
        },
        {"name": "scan_server", "args": {"server": "web1"}, "id": "2"},
    ]
    assistant = start(add_model("a", AIMessage("", tool_calls=calls), AIMessage("unused")))
    reply = asyncio.run(assistant.ask("t", "Both"))
    assert [request["type"] for request in reply.activation_requests] == ["activation", "root"]


@pytest.mark.parametrize(
    ("failure", "kind", "reason"),
    [
        (TimeoutError("too slow"), FailureKind.ERROR, "TimeoutError: too slow"),
        (REFUSAL, FailureKind.REFUSAL, "cyber"),
    ],
)
def test_user_picks_another_model_after_a_failure(start, add_model, failure, kind, reason):
    first = start(add_model("a", AIMessage("Hello"), failure))
    add_model("b", AIMessage("unused"))
    asyncio.run(first.ask("t", "Hi"))
    with pytest.raises(ModelFailureError) as error:
        asyncio.run(first.ask("t", "Scan web1"))
    assert (error.value.kind, error.value.reason) == (kind, reason)
    assert len(add_model.sent) == 2, "another model was called automatically"

    second = start(add_model("b", AIMessage("Done")))
    assert asyncio.run(second.retry("t")).text == "Done"
    assert [m.content for m in add_model.sent[-1][1:]] == ["Hi", "Hello", "Scan web1"]


def test_answers_reach_the_pending_questions(start, add_model, monkeypatch):
    """A question the model asks gets the user's answer when the conversation goes on.

    The answer is redacted like a message, as it is kept with the conversation (#46, SEC-04).
    """
    from langchain.tools import tool
    from langgraph.types import interrupt

    @tool
    async def ask(question: str) -> str:
        """Ask the user."""
        return f"The user chose {interrupt({'type': 'question', 'question': question})}"

    call = AIMessage("", tool_calls=[{"name": "ask", "args": {"question": "Which?"}, "id": "1"}])
    model = add_model("a", call, AIMessage("Thanks"))
    servers = create_autospec(ServerStore, instance=True)
    servers.all.return_value = [Server("web1", "10.0.0.1", "scan", "/key", "key")]
    monkeypatch.setitem(TOOL_RULES, "ask", "When you need the user to choose.")
    checkpointer = InMemorySaver()
    assistant = Assistant(model, [ask], Redactor(servers), checkpointer)
    [request] = asyncio.run(assistant.ask("t", "Hi")).activation_requests
    assert (request["type"], request["question"]) == ("question", "Which?")

    answers = {request["id"]: ["10.0.0.1"], "other": ["ignored"]}
    reply = asyncio.run(assistant.resume("t", answers))
    assert reply.text == "Thanks"
    assert add_model.sent[-1][-1].content == "The user chose ['web1']"
    assert "10.0.0.1" not in repr(checkpointer.writes)


def test_conversation_needs_a_model(start):
    with pytest.raises(ValueError, match="Unknown provider"):
        start("")


def test_unknown_tool_is_rejected(start, add_model):
    call = AIMessage("", tool_calls=[{"name": "rm_rf", "args": {}, "id": "1"}])
    reply = asyncio.run(start(add_model("a", call, AIMessage("I cannot do that"))).ask("t", "Hi"))
    assert reply.text == "I cannot do that"
    assert "rm_rf is not a valid tool" in add_model.sent[-1][-1].content


@dataclass
class NoteState:
    note: str


@tool
def remember(note: str) -> Command:
    """Keep a note in the conversation."""
    return Command(update=NoteState(note))


def test_result_that_cannot_be_redacted_is_refused_and_the_turn_goes_on(
    start, add_model, monkeypatch
):
    """SEC-04: the model is told the result was refused, and the conversation can go on."""
    monkeypatch.setitem(TOOL_RULES, "remember", "When the user asks you to keep a note.")
    call = AIMessage("", tool_calls=[{"name": "remember", "args": {"note": "10.0.0.1"}, "id": "1"}])
    model = add_model("a", call, AIMessage("I could not keep it"), AIMessage("Hello"))
    assistant = start(model, extra=[remember])

    assert asyncio.run(assistant.ask("t", "Remember web1")).text == "I could not keep it"
    refused = add_model.sent[-1][-1]
    assert isinstance(refused, ToolMessage)
    assert (refused.tool_call_id, refused.status) == ("1", "error")
    assert "NoteState cannot be redacted" in refused.content
    assert asyncio.run(assistant.ask("t", "Hi")).text == "Hello"


def test_conversation_uses_the_effort_the_user_picked(start, add_model):
    """MDL-01: every call of the conversation, tools and continuing included."""
    model = add_model("a", REQUEST, AIMessage("Still a draft"), supports_effort=True)
    assistant = start(model, "high")
    asyncio.run(assistant.ask("t", "Activate the ports check"))
    asyncio.run(assistant.resume("t"))
    assert add_model.efforts == ["high", "high"]


def test_without_a_pick_the_model_runs_at_its_default(start, add_model):
    """No task default is put in: the screen shows the model's own default as the one used."""
    add_model("b", AIMessage("unused"), supports_effort=True)
    reply = asyncio.run(
        start(add_model("a", AIMessage("Hello"), supports_effort=True)).ask("t", "Hi")
    )
    assert reply.text == "Hello"
    assert add_model.efforts == [None], "another model was called"


def test_same_model_gets_the_effort_of_each_task(start, add_model):
    spec = add_model("a", AIMessage("Hello"), AIMessage("check"), supports_effort=True)
    asyncio.run(start(spec, "low").ask("t", "Hi"))
    create_task_model(spec, ModelTask.WRITE_CHECK).invoke("Write a check")
    assert add_model.efforts == ["low", "high"]


def test_failure_is_not_retried_at_a_higher_effort(start, add_model):
    add_model("b", AIMessage("unused"), supports_effort=True)
    assistant = start(add_model("a", TimeoutError("too slow"), supports_effort=True), "low")
    with pytest.raises(ModelFailureError):
        asyncio.run(assistant.ask("t", "Hi"))
    assert add_model.efforts == ["low"]


def test_model_gets_the_built_system_prompt(start, add_model):
    asyncio.run(start(add_model("a", AIMessage("Hello"))).ask("t", "Hi"))
    [[system, *_]] = add_model.sent
    assert isinstance(system, SystemMessage)
    assert system.content.startswith("You help administrators")
    assert "- request_activation:" in system.content


def test_system_prompt_is_redacted_too(start, add_model, monkeypatch):
    # A summary of earlier turns could repeat an address the user typed.
    monkeypatch.setattr(PromptBuilder, "build", lambda self, **_: "<summary>10.0.0.1</summary>")
    asyncio.run(start(add_model("a", AIMessage("Hello"))).ask("t", "Hi"))
    [[system, *_]] = add_model.sent
    assert system.content == "<summary>web1</summary>"


class Recorder(PostHook):
    def __init__(self):
        self.ends = []

    async def after(self, end, model):
        self.ends.append(end)


@pytest.fixture
def recorder(monkeypatch):
    hook = Recorder()
    monkeypatch.setitem(POST_HOOKS, ModelTask.CHAT, (RunLogHook(), hook))
    return hook


def test_prehook_stops_the_turn_before_the_model(start, add_model, recorder, monkeypatch):
    class Duplicate(PreHook):
        async def before(self, start, model):
            return PreDecision("already handled")

    monkeypatch.setitem(PRE_HOOKS, ModelTask.CHAT, (Duplicate(),))
    reply = asyncio.run(start(add_model("a", AIMessage("unused"))).ask("t", "Hi"))
    assert reply == Reply(stop_reason="already handled")
    assert add_model.sent == []
    [end] = recorder.ends
    assert (end.outcome, end.stop_reason) == (TaskOutcome.STOPPED, "already handled")


def test_posthooks_run_however_the_turn_ends(start, add_model, recorder):
    assistant = start(add_model("a", REQUEST, AIMessage("Still a draft"), TimeoutError("slow")))
    asyncio.run(assistant.ask("t", "Activate the ports check"))
    asyncio.run(assistant.resume("t"))
    with pytest.raises(ModelFailureError):
        asyncio.run(assistant.ask("t", "And now?"))
    assert [end.outcome for end in recorder.ends] == [
        TaskOutcome.ACTIVATION_REQUEST,
        TaskOutcome.ANSWER,
        TaskOutcome.FAILED,
    ]
    assert recorder.ends[0].tools == ("request_activation",)
    assert recorder.ends[2].failure is FailureKind.ERROR


class FailingSaver(InMemorySaver):
    """A conversation store whose database goes away after `reads` reads."""

    def __init__(self, reads):
        super().__init__()
        self.reads = reads

    async def aget_tuple(self, config):
        if self.reads == 0:
            raise DatabaseError("Could not use the stored conversations (OperationalError)")
        self.reads -= 1
        return await super().aget_tuple(config)


@pytest.mark.parametrize("reads", [0, 1], ids=["at-the-start", "during-the-turn"])
def test_database_error_is_recorded_as_the_end_of_the_turn(add_model, recorder, reads):
    """#88: reading the conversation is part of the task, so the posthooks see it fail."""
    servers = create_autospec(ServerStore, instance=True)
    servers.all.return_value = []
    model = add_model("a", AIMessage("unused"))
    assistant = Assistant(model, [], Redactor(servers), FailingSaver(reads))
    with pytest.raises(DatabaseError):
        asyncio.run(assistant.ask("t", "Hi"))
    [end] = recorder.ends
    assert (end.outcome, end.error) == (TaskOutcome.FAILED, "DatabaseError")


def test_answer_settings_that_cannot_be_read_are_recorded_as_the_end(add_model, recorder):
    """#88: the settings are read inside the task too."""
    servers = create_autospec(ServerStore, instance=True)
    servers.all.return_value = []
    preferences = create_autospec(PreferenceStore, instance=True)
    preferences.get.side_effect = DatabaseError("Could not connect to the database")
    model = add_model("a", AIMessage("unused"))
    assistant = Assistant(model, [], Redactor(servers), InMemorySaver(), preferences=preferences)
    with pytest.raises(DatabaseError):
        asyncio.run(assistant.ask("t", "Hi", user=1))
    [end] = recorder.ends
    assert (end.outcome, end.error) == (TaskOutcome.FAILED, "DatabaseError")
    assert add_model.sent == []


def test_run_log_keeps_the_redacted_input_and_usage(start, add_model, recorder, caplog):
    usage = {"input_tokens": 120, "output_tokens": 30, "total_tokens": 150}
    caplog.set_level(logging.INFO, logger="agent.runs")
    asyncio.run(
        start(add_model("a", AIMessage("Hello", usage_metadata=usage))).ask(
            "t", "Is 10.0.0.1 safe?"
        )
    )
    [record] = [json.loads(r.getMessage()) for r in caplog.records if r.name == "agent.runs"]
    assert record["input"] == "Is web1 safe?"
    assert (record["input_tokens"], record["output_tokens"]) == (120, 30)
    assert "10.0.0.1" not in caplog.text


def test_reply_carries_the_verdicts_of_code(start, add_model, scanner, recorder, monkeypatch):
    monkeypatch.setattr(tools_module, "format_report", lambda report: "web1: ports is vulnerable")
    scanner.check_report.return_value = ServerReport(
        "web1",
        check_results=(CheckResult("web1", "ports", Status.VULNERABLE, version=2),),
        only_checks=True,
    )
    call = AIMessage(
        "",
        tool_calls=[{"name": "run_check", "args": {"name": "ports", "server": "web1"}, "id": "1"}],
    )
    reply = asyncio.run(start(add_model("a", call, AIMessage("All safe"))).ask("t", "Check web1"))

    # The model may say anything; the verdict shown with it is the one the tool made (AGT-03).
    assert reply.text == "All safe"
    [report] = reply.reports
    assert [(r.check, r.version, r.status) for r in report.check_results] == [
        ("ports", 2, Status.VULNERABLE)
    ]
    assert recorder.ends[0].reports == reply.reports
    assert recorder.ends[0].answer == "All safe", "a posthook can check it (AGT-02)"
    assert add_model.sent[-1][-1].content == "web1: ports is vulnerable"


def test_hook_calls_the_model_at_the_picked_effort(start, add_model, recorder, monkeypatch):
    class Ask(PreHook):
        async def before(self, start, model):
            await model([HumanMessage("Duplicate?")])
            return PreDecision()

    monkeypatch.setitem(PRE_HOOKS, ModelTask.CHAT, (Ask(),))
    spec = add_model("a", AIMessage("no"), AIMessage("Hello"), supports_effort=True)
    asyncio.run(start(spec, "high").ask("t", "Hi"))
    assert add_model.efforts == ["high", "high"]


def test_hook_calls_the_chosen_model_redacted(start, add_model, recorder, monkeypatch):
    answers = []

    class Ask(PreHook):
        async def before(self, start, model):
            answers.append((await model([HumanMessage("Is 10.0.0.1 a duplicate?")])).text)
            return PreDecision()

    monkeypatch.setitem(PRE_HOOKS, ModelTask.CHAT, (Ask(),))
    add_model("b", AIMessage("unused"))
    reply = asyncio.run(start(add_model("a", AIMessage("no"), AIMessage("Hello"))).ask("t", "Hi"))
    assert (answers, reply.text) == (["no"], "Hello")
    assert add_model.sent[0][0].content == "Is web1 a duplicate?"


def test_hook_does_not_fall_back_when_the_model_refuses(start, add_model, recorder, monkeypatch):
    class Ask(PreHook):
        async def before(self, start, model):
            await model([HumanMessage("Duplicate?")])
            return PreDecision()

    monkeypatch.setitem(PRE_HOOKS, ModelTask.CHAT, (Ask(),))
    add_model("b", AIMessage("unused"))
    refusal = REFUSAL
    reply = asyncio.run(start(add_model("a", refusal)).ask("t", "Hi"))
    assert reply.stop_reason == "Ask failed: ModelFailureError"
    assert len(add_model.sent) == 1, "another model was called"


@pytest.fixture
def compact_early(monkeypatch):
    """Compact before every model call once there is a turn to summarize, keeping one message."""
    monkeypatch.setattr(CompactionMiddleware, "tokens", 1)
    monkeypatch.setattr(CompactionMiddleware, "keep_messages", 1)


def test_conversation_continues_from_the_summary(start, add_model, recorder, compact_early):
    add_model("b", AIMessage("unused"), supports_effort=True)
    usage = {"input_tokens": 50, "output_tokens": 10, "total_tokens": 60}
    summary = AIMessage(
        "Wrote the ports check for 10.0.0.1; it waits for activation", usage_metadata=usage
    )
    assistant = start(add_model("a", AIMessage("Written"), summary, AIMessage("Still waiting")))
    asyncio.run(assistant.ask("t", "Write a ports check for 10.0.0.1"))
    assert asyncio.run(assistant.ask("t", "Is it active?")).text == "Still waiting"

    _, request, after = add_model.sent
    # The summary is requested from the chosen model only, without the address (SEC-04, MDL-01).
    assert add_model.efforts == [None, None, None], "another model was called"
    assert request[0].content == SUMMARY_PROMPT
    assert "web1" in request[1].content
    assert "10.0.0.1" not in str(request)
    # The model reads the summary as data in the system prompt, not as the user's words.
    system, moved, question = after
    assert "<summary>\nWrote the ports check for web1; it waits for activation\n</summary>" in (
        system.content
    )
    assert (moved.content, question.content) == (SUMMARY_MOVED, "Is it active?")
    assert recorder.ends[-1].input_tokens == 50


def test_unknown_stays_unknown_after_compaction(start, add_model, scanner, monkeypatch):
    # Only the long answer of the first turn crosses the limit, so the second turn compacts once.
    monkeypatch.setattr(CompactionMiddleware, "tokens", 300)
    monkeypatch.setattr(CompactionMiddleware, "keep_messages", 1)
    monkeypatch.setattr(tools_module, "format_report", lambda report: "web1: ports unknown")
    scanner.check_report.return_value = ServerReport(
        "web1",
        check_results=(CheckResult("web1", "ports", Status.UNKNOWN, version=2),),
        only_checks=True,
    )

    def run_check(call_id):
        args = {"name": "ports", "server": "web1"}
        return AIMessage("", tool_calls=[{"name": "run_check", "args": args, "id": call_id}])

    assistant = start(
        add_model(
            "a",
            run_check("1"),
            AIMessage("ports could not be checked. " + "Here is why. " * 200),
            AIMessage("Ran the ports check on web1"),
            run_check("2"),
            AIMessage("ports still could not be checked"),
        )
    )
    asyncio.run(assistant.ask("t", "Check ports on web1"))
    reply = asyncio.run(assistant.ask("t", "And now?"))

    # The summary carries no verdict; the tool reads it again, unchanged (CHK-04, AGT-03).
    assert add_model.sent[2][0].content == SUMMARY_PROMPT
    assert "<summary>\nRan the ports check on web1\n</summary>" in add_model.sent[3][0].content
    [report] = reply.reports
    assert [r.status for r in report.check_results] == [Status.UNKNOWN]
    assert reply.text == "ports still could not be checked"


def test_summary_refusal_is_not_sent_to_another_model(start, add_model, compact_early):
    add_model("b", AIMessage("unused"), supports_effort=True)
    refusal = REFUSAL
    assistant = start(add_model("a", AIMessage("Hello"), refusal))
    asyncio.run(assistant.ask("t", "Hi"))
    with pytest.raises(ModelFailureError) as error:
        asyncio.run(assistant.ask("t", "Scan web1"))
    assert error.value.kind is FailureKind.REFUSAL
    assert add_model.efforts == [None, None], "another model was called"


def events(stream):
    async def collect():
        return [event async for event in stream]

    return asyncio.run(collect())


def text(streamed):
    return "".join(event.text for event in streamed if event.kind is EventKind.TEXT)


def test_streamed_answer_comes_in_pieces_and_ends(start, add_model):
    assistant = start(add_model("a", AIMessage("Hello there"), AIMessage("Again")))
    streamed = events(assistant.stream_ask("t", "Hi"))

    assert [event.kind for event in streamed] == [EventKind.TEXT] * 3 + [EventKind.END]
    assert text(streamed) == "Hello there"
    # The streamed turn is kept in the conversation like any other.
    assert asyncio.run(assistant.ask("t", "And?")).text == "Again"
    assert [m.content for m in add_model.sent[-1][1:]] == ["Hi", "Hello there", "And?"]


def test_a_summary_of_the_thinking_is_told_apart_from_the_answer(start, add_model):
    thought = {"type": "reasoning", "reasoning": "web1 first", "index": 0}
    reply = AIMessage([thought, {"type": "text", "text": "Hello", "index": 1}])
    streamed = events(start(add_model("a", reply)).stream_ask("t", "Hi"))
    told = [(e.kind, e.text) for e in streamed if e.text]
    assert told == [(EventKind.THINKING, "web1 first"), (EventKind.TEXT, "Hello")]


def test_tool_events_carry_only_the_name_and_outcome(start, add_model, scanner, monkeypatch):
    monkeypatch.setattr(tools_module, "format_report", lambda report: "web1: ports is vulnerable")
    scanner.check_report.return_value = ServerReport(
        "web1",
        check_results=(CheckResult("web1", "ports", Status.VULNERABLE, version=2),),
        only_checks=True,
    )
    call = AIMessage(
        "",
        tool_calls=[{"name": "run_check", "args": {"name": "ports", "server": "web1"}, "id": "1"}],
    )
    streamed = events(start(add_model("a", call, AIMessage("Checked"))).stream_ask("t", "Check"))

    # Arguments and results may hold text from the server, so only the name and how the call
    # ended are sent (SEC-06).
    assert [event for event in streamed if event.tool] == [
        StreamEvent(EventKind.TOOL_START, tool="run_check"),
        StreamEvent(EventKind.TOOL_END, tool="run_check", outcome=ToolOutcome.DONE),
    ]
    assert "vulnerable" not in text(streamed)
    # The verdict comes with the end, as code made it (AGT-03).
    end = streamed[-1]
    assert end.kind is EventKind.END
    assert [r.status for r in end.reports[0].check_results] == [Status.VULNERABLE]
    assert not end.contradicts


@pytest.mark.parametrize(
    ("answer", "contradicts"), [("web1 is safe.", True), ("web1 is not safe.", False)]
)
def test_an_answer_against_the_verdict_is_told(
    start, add_model, scanner, monkeypatch, answer, contradicts
):
    """AGT-02: with the end of the turn. The verdict itself stays as it is."""
    monkeypatch.setattr(tools_module, "format_report", lambda report: "web1: ports is vulnerable")
    result = CheckResult("web1", "ports", Status.VULNERABLE, version=2)
    scanner.check_report.return_value = ServerReport(
        "web1", check_results=(result,), only_checks=True
    )
    call = {"name": "run_check", "args": {"name": "ports", "server": "web1"}, "id": "1"}
    model = add_model("a", AIMessage("", tool_calls=[call]), AIMessage(answer))
    assistant = start(model)
    assert events(assistant.stream_ask("t", "Check"))[-1].contradicts is contradicts


def tool_results(sent):
    return {m.name: (m.content, m.status) for m in sent if isinstance(m, ToolMessage)}


def outcomes(streamed):
    return {e.tool: e.outcome for e in streamed if e.kind is EventKind.TOOL_END}


def test_an_empty_result_is_told_apart_from_no_answer(start, add_model):
    """GPT read an empty list as a tool that does not answer and gave up after five tries."""
    calls = [
        {"name": "list_facts", "args": {}, "id": "1"},
        {"name": "list_servers", "args": {}, "id": "2"},
    ]
    model = add_model("a", AIMessage("", tool_calls=calls), AIMessage("No facts yet"))
    streamed = events(start(model).stream_ask("t", "What can you check?"))
    assert tool_results(add_model.sent[-1]) == {
        "list_facts": (EMPTY_RESULT, "success"),
        "list_servers": ('["web1"]', "success"),
    }
    assert outcomes(streamed) == {"list_facts": ToolOutcome.EMPTY, "list_servers": ToolOutcome.DONE}
    assert text(streamed) == "No facts yet"


def test_a_rejected_call_fails_with_its_reason(start, add_model, checks):
    checks.active.side_effect = CheckError("No version of nope is active on web1")
    call = {"name": "run_check", "args": {"name": "nope", "server": "web1"}, "id": "1"}
    model = add_model("a", AIMessage("", tool_calls=[call]), AIMessage("There is no such check"))
    streamed = events(start(model).stream_ask("t", "Run nope"))
    assert tool_results(add_model.sent[-1]) == {
        "run_check": ("Rejected: No version of nope is active on web1", "error")
    }
    assert outcomes(streamed) == {"run_check": ToolOutcome.FAILED}


def test_an_unexpected_error_fails_the_call_and_not_the_turn(start, add_model, scanner, caplog):
    """The model hears of it and tells the user; the error's message is not passed on (SEC-04)."""
    scanner.check_report.side_effect = RuntimeError("could not reach db.internal:5432")
    call = {"name": "run_check", "args": {"name": "ports", "server": "web1"}, "id": "1"}
    model = add_model("a", AIMessage("", tool_calls=[call]), AIMessage("The check failed"))
    streamed = events(start(model).stream_ask("t", "Run ports"))
    failed = "Failed: the tool stopped with an error (RuntimeError). Its result is unknown."
    assert tool_results(add_model.sent[-1]) == {"run_check": (failed, "error")}
    assert outcomes(streamed) == {"run_check": ToolOutcome.FAILED}
    assert (text(streamed), streamed[-1].kind) == ("The check failed", EventKind.END)
    assert "db.internal" not in caplog.text


def test_streamed_activation_request_waits_for_the_administrator(start, checks, add_model):
    assistant = start(add_model("a", REQUEST, AIMessage("Still a draft")))
    streamed = events(assistant.stream_ask("t", "Activate the ports check"))

    [request] = streamed[1].activation_requests
    assert streamed == [
        StreamEvent(EventKind.TOOL_START, tool="request_activation"),
        StreamEvent(EventKind.ACTIVATION_REQUEST, activation_requests=(request,)),
        StreamEvent(EventKind.END),
    ]
    assert request == {
        "id": request["id"],
        "type": "activation",
        "check": "ports",
        "version": 2,
        "source": "source",
    }
    resumed = events(assistant.stream_resume("t"))
    assert resumed[0] == StreamEvent(
        EventKind.TOOL_END, tool="request_activation", outcome=ToolOutcome.DONE
    )
    assert text(resumed) == "Still a draft"
    # Resuming is not an activation: the decision is read from the store (SRV-04).
    assert add_model.sent[-1][-1].content == "ports version 2: draft"
    checks.activate.assert_not_called()


def test_streamed_refusal_is_an_event_and_not_sent_elsewhere(start, add_model):
    add_model("b", AIMessage("unused"))
    refusal = REFUSAL
    streamed = events(start(add_model("a", refusal)).stream_ask("t", "Scan web1"))

    assert streamed == [
        StreamEvent(EventKind.MODEL_FAILURE, failure=FailureKind.REFUSAL, reason="cyber"),
        StreamEvent(EventKind.END),
    ]
    assert len(add_model.sent) == 1, "another model was called automatically"
    # The user picks another model and answers the same message again (MDL-04).
    retried = events(start(add_model("b", AIMessage("Done"))).stream_retry("t"))
    assert text(retried) == "Done"


def test_streamed_turn_stopped_by_a_prehook(start, add_model, monkeypatch):
    class Duplicate(PreHook):
        async def before(self, start, model):
            return PreDecision("already handled")

    monkeypatch.setitem(PRE_HOOKS, ModelTask.CHAT, (Duplicate(),))
    streamed = events(start(add_model("a", AIMessage("unused"))).stream_ask("t", "Hi"))
    assert streamed == [StreamEvent(EventKind.END, stop_reason="already handled")]


def test_summary_is_not_streamed(start, add_model, compact_early):
    summary = AIMessage("The user said hi")
    assistant = start(add_model("a", AIMessage("Hello"), summary, AIMessage("Fine")))
    asyncio.run(assistant.ask("t", "Hi"))
    assert text(events(assistant.stream_ask("t", "How are you?"))) == "Fine"


def test_turn_stops_when_the_listener_stops(start, add_model, scanner):
    started, stopped = asyncio.Event(), asyncio.Event()

    async def slow_scan(servers):
        started.set()
        try:
            await asyncio.sleep(60)
        finally:
            stopped.set()

    scanner.scan.side_effect = slow_scan
    call = AIMessage(
        "", tool_calls=[{"name": "scan_server", "args": {"server": "web1"}, "id": "1"}]
    )
    assistant = start(add_model("a", call, AIMessage("unused")))

    async def listen_to_the_first_event():
        stream = assistant.stream_ask("t", "Scan")
        event = await anext(stream)
        await asyncio.wait_for(started.wait(), 5)
        await stream.aclose()
        # The running tool was stopped before the events were closed, not left running.
        assert stopped.is_set()
        return event

    assert asyncio.run(listen_to_the_first_event()) == StreamEvent(
        EventKind.TOOL_START, tool="scan_server"
    )


def test_a_turn_that_never_ends_is_stopped_and_can_go_on(start, add_model, monkeypatch):
    """SEC-06: a model that keeps calling tools stops, and a person decides whether it goes on."""
    monkeypatch.setattr(ModelCallsMiddleware.__init__, "__defaults__", (3,))
    calls = [
        AIMessage("", tool_calls=[{"name": "list_servers", "args": {}, "id": f"c{n}"}])
        for n in range(4)
    ]
    assistant = start(add_model("a", *calls, AIMessage("Done")))
    with pytest.raises(ModelFailureError) as error:
        asyncio.run(assistant.ask("t", "List them"))
    assert error.value.kind is FailureKind.LIMIT
    assert len(add_model.sent) == 3
    # What it did is kept, and trying again counts anew.
    assert asyncio.run(assistant.retry("t")).text == "Done"
    assert len(add_model.sent) == 5
    assert sum(isinstance(m, ToolMessage) for m in add_model.sent[-1]) == 4
