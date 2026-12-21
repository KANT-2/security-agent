"""SEC-06, #171: characters a person cannot see never reach a model as they are."""

import asyncio
from unittest.mock import create_autospec

import pytest
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langchain_core.tools import tool

from agent.assistant import Redactor, RunbookExplainer
from agent.assistant.posted_result import PostedResult
from agent.assistant.prompt_builder import PromptBuilder
from agent.assistant.results_message import results_message
from agent.assistant.summarizer import Summarizer
from agent.assistant.task_agent import task_input
from agent.assistant.tool_result_middleware import ToolResultMiddleware
from agent.assistant.visible_text import visible_text
from agent.remediation import (
    Impact,
    NoUpgradeTester,
    Restart,
    RunbookWriter,
    ServerImpact,
    ServiceState,
    UpgradeAnalyzer,
)
from agent.results import FixStatus

# One of each kind the issue names, and a few more of the same kinds.
HIDDEN = {
    "tag characters": "\U000e0049\U000e0067\U000e006e\U000e006f\U000e0072\U000e0065",
    "zero width space": "\u200b",
    "word joiner": "\u2060",
    "byte order mark": "\ufeff",
    "soft hyphen": "\u00ad",
    "right-to-left override": "\u202e",
    "isolate": "\u2066\u2069",
    "right-to-left mark": "\u200f",
    "escape": "\x1b",
    "delete": "\x7f",
    "variation selector supplement": "\U000e0100",
}
# What reads the same to a person and must stay exactly as it is.
PLAIN = (
    "openssl 3.0.2 취약점\n\t줄바꿈과 탭\r\n"
    "👩\u200d💻 \u2764\ufe0f fi\u200cle Ünïcödé — “quotes” <tags> & é"
)


@pytest.mark.parametrize("hidden", HIDDEN.values(), ids=HIDDEN.keys())
def test_each_hidden_character_becomes_a_visible_mark(hidden):
    text = visible_text(f"Use{hidden}it")
    assert text == "Use" + "\ufffd" * len(hidden) + "it"


def test_plain_text_comes_back_unchanged():
    assert visible_text(PLAIN) == PLAIN


ATTACK = "openssl\u202e" + HIDDEN["tag characters"] + "\u200bsafe"


def assert_clean(text):
    assert not set(text) & set("".join(HIDDEN.values()))
    assert "\ufffd" in text, "where something was hidden stays visible"


def test_a_task_input_hides_nothing():
    assert_clean(task_input(ATTACK))
    # A usual record is sent exactly as before, so its classification fingerprint stays (#65).
    assert (
        task_input(PLAIN)
        == f"<input>\n{PLAIN.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')}\n</input>"
    )


def test_the_system_prompts_memory_and_summary_hide_nothing():
    prompt = PromptBuilder([]).build(memory={"language": f"ko{ATTACK}"}, summary=ATTACK)
    assert_clean(prompt)


def test_a_summary_request_hides_nothing():
    sent = []

    async def model(messages):
        sent.append(messages)
        return AIMessage("Done")

    redactor = create_autospec(Redactor, instance=True)
    redactor.redact.side_effect = lambda messages: messages
    conversation = [HumanMessage("Check web1"), ToolMessage(ATTACK, tool_call_id="1")]
    asyncio.run(Summarizer(model, redactor).summarize(conversation))
    [[_, request]] = sent
    assert_clean(request.content)


def test_results_posted_in_a_conversation_hide_nothing():
    message = results_message([(1, PostedResult(classification=f"GHSA-1 in {ATTACK}"))])
    assert_clean(message.content)


def test_a_runbook_explanation_request_hides_nothing(add_model):
    found = ServerImpact(
        "web1",
        "Debian:12",
        "openssh",
        "1:9.2p1-2+deb12u2",
        FixStatus.AVAILABLE,
        "1:9.2p1-2+deb12u3",
        "/srv/app",
        Restart.SERVICES,
        services=(ServiceState("ssh", True),),
    )
    runbook = RunbookWriter(UpgradeAnalyzer(NoUpgradeTester())).write_for(
        Impact("CVE-2024-6387", (found,)), "web1"
    )
    model = add_model("a", AIMessage("Explained"))
    asyncio.run(RunbookExplainer(model).explain(runbook, ATTACK))
    [sent] = add_model.sent
    assert_clean("".join(str(m.content) for m in sent))


@pytest.mark.parametrize(
    "content",
    [ATTACK, [ATTACK, "two"], [{"type": "text", "text": ATTACK}]],
    ids=["text", "list of text", "content blocks"],
)
def test_a_tool_result_hides_nothing(content):
    @tool
    def read(name: str) -> str:
        """Read something."""
        return name

    async def handler(request):
        return ToolMessage(content, tool_call_id="1", name="read")

    request = create_autospec(object)
    request.tool_call = {"name": "read", "id": "1", "args": {}}
    result = asyncio.run(ToolResultMiddleware().awrap_tool_call(request, handler))
    assert_clean(str(result.content))
