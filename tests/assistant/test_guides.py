import asyncio
import json
import re
import shlex
from pathlib import Path
from unittest.mock import create_autospec

import pytest
from langchain_core.messages import AIMessage, SystemMessage, ToolMessage
from langgraph.checkpoint.memory import InMemorySaver

from agent.assistant import Assistant, Guide, GuideBook, Redactor, build_tools
from agent.assistant.prompt_builder import PromptBuilder
from agent.assistant.system_prompt import TOOL_RULES
from agent.assistant.tools import guide_tool
from agent.checks import CheckStore
from agent.cli import build_parser
from agent.probes import FactCatalog
from agent.scan import Scanner
from agent.servers import ServerStore

REPOSITORY = Path(__file__).resolve().parents[2]
SCREEN_WORDS = REPOSITORY / "frontend" / "src" / "i18n" / "ko.json"
GUIDE = Guide("server-registration", "How to register a server.", "Open the screen.\n")
BOOK = GuideBook([GUIDE])
TOOLS = build_tools(
    create_autospec(ServerStore, instance=True),
    create_autospec(FactCatalog, instance=True),
    create_autospec(CheckStore, instance=True),
    create_autospec(Scanner, instance=True),
)


def write(folder: Path, text: str) -> Path:
    folder.mkdir(parents=True)
    path = folder / "SKILL.md"
    path.write_text(text, "utf-8")
    return path


def test_guide_is_read_from_its_front_matter_and_body(tmp_path):
    path = write(tmp_path / "a-b", "---\nname: a-b\ndescription: Does a.\n---\n\nBody.\n\n")
    assert Guide.read(path) == Guide("a-b", "Does a.", "Body.\n")


@pytest.mark.parametrize(
    "text",
    [
        "name: a-b\ndescription: x\n\nBody.\n",
        "---\nname: a-b\n---\nBody.\n",
        "---\nname: a-b\ndescription: x\nallowed-tools: Bash\n---\nBody.\n",
        "---\nname: a-b\nname: a-b\ndescription: x\n---\nBody.\n",
        "---\nname: other\ndescription: x\n---\nBody.\n",
        "---\nname: a-b\ndescription:\n---\nBody.\n",
        "---\nname: a-b\ndescription: x\n---\n\n",
    ],
)
def test_a_guide_that_is_not_well_formed_is_refused(tmp_path, text):
    with pytest.raises(ValueError):
        Guide.read(write(tmp_path / "a-b", text))


def test_two_guides_of_one_name_are_refused():
    with pytest.raises(ValueError, match="server-registration"):
        GuideBook([GUIDE, GUIDE])


def test_the_guides_in_the_repository_load():
    book = GuideBook.load()
    assert "server-registration" in book.descriptions()
    assert "live-server-usage" in book.descriptions()
    assert "scan-results" in book.descriptions()
    assert "check-activation" in book.descriptions()
    assert "fact-approval" in book.descriptions()
    guide = book.get("server-registration")
    assert guide is not None
    assert "no CSV import or bulk registration menu" in guide.body


def test_the_rule_names_only_guides_there_are_and_keeps_none_from_being_read():
    """#168: it said not to read a guide for scan results, which one of them is about."""
    rule = TOOL_RULES["read_guide"]
    named = set(re.findall(r"read ([a-z]+(?:-[a-z]+)+)", rule))
    assert named == {
        "server-registration",
        "live-server-usage",
        "scan-results",
        "check-activation",
        "fact-approval",
    }
    assert named <= set(GuideBook.load().descriptions())
    # What a scan found is answered from its report; where results arrive, from the guide.
    never = rule.partition("Do not call it")[2].partition(".")[0]
    assert "what a scan found" in never and "scan results" not in never


def test_prompt_lists_the_guides_without_their_bodies():
    prompt = PromptBuilder([*TOOLS, guide_tool(BOOK)], guides=BOOK.descriptions()).build()
    assert "- read_guide:" in prompt
    assert "Before answering a product how-to question, call this tool" in prompt
    assert "without suggesting an unverified menu or feature" in prompt
    assert "  - server-registration: How to register a server." in prompt
    assert "Open the screen." not in prompt


def test_the_guide_tool_and_its_list_go_together():
    with pytest.raises(ValueError, match="read_guide"):
        PromptBuilder([*TOOLS, guide_tool(BOOK)])
    with pytest.raises(ValueError, match="read_guide"):
        PromptBuilder(TOOLS, guides=BOOK.descriptions())


def test_unknown_guide_is_rejected_with_the_names():
    result = asyncio.run(guide_tool(BOOK).ainvoke({"name": "../../.env"}))
    assert result.startswith("Rejected:")
    assert "server-registration" in result


@pytest.fixture
def start():
    servers = create_autospec(ServerStore, instance=True)
    servers.all.return_value = []
    return lambda model, guides: Assistant(
        model, TOOLS, Redactor(servers), InMemorySaver(), guides=guides
    )


def test_guide_body_reaches_the_model_only_when_read(start, add_model):
    call = AIMessage(
        "", tool_calls=[{"name": "read_guide", "args": {"name": "server-registration"}, "id": "1"}]
    )
    model = add_model(
        "a", AIMessage("Scanned."), call, AIMessage("Open the screen."), AIMessage("5")
    )
    assistant = start(model, BOOK)
    asyncio.run(assistant.ask("t", "Scan web1"))
    asyncio.run(assistant.ask("t", "How do I add a server?"))
    asyncio.run(assistant.ask("t", "What is 2 + 3?"))
    first, before_read, after_read, next_turn = add_model.sent
    assert "read_guide" in add_model.tools[0]
    assert not any("Open the screen." in str(m.content) for m in first)
    [system, *_] = first
    assert isinstance(system, SystemMessage)
    assert "server-registration" in system.content
    [read] = [m for m in after_read if isinstance(m, ToolMessage)]
    assert read.content == "Open the screen.\n"
    rule = "Use the product guide returned in this turn to answer"
    assert rule in after_read[0].text
    assert rule not in before_read[0].text
    assert rule not in next_turn[0].text


def test_without_guides_there_is_no_guide_tool(start, add_model):
    asyncio.run(start(add_model("a", AIMessage("Hello")), GuideBook([])).ask("t", "Hi"))
    [[system, *_]] = add_model.sent
    assert "read_guide" not in add_model.tools[0]
    assert "read_guide" not in system.content


def _screen_words(value) -> set[str]:
    if isinstance(value, dict):
        return set().union(*(_screen_words(v) for v in value.values()))
    return {value} if isinstance(value, str) else set()


@pytest.mark.parametrize("guide", sorted(GuideBook.load().descriptions()))
def test_guides_name_only_screen_words_and_commands_that_exist(guide):
    body = GuideBook.load().get(guide).body
    words = _screen_words(json.loads(SCREEN_WORDS.read_text("utf-8")))
    assert set(re.findall(r"\*\*(.+?)\*\*", body)) <= words
    parser = build_parser()
    for command in re.findall(r"vuln-agent ([^`\n]+)", body):
        parser.parse_args(shlex.split(command))


def test_the_screen_names_the_guide_tool():
    words = json.loads(SCREEN_WORDS.read_text("utf-8"))
    assert words["tools"]["read_guide"]
