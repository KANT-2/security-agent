"""AGT-01, #33: the model is told the check language, and writes and changes checks with it.

The interpreter, the stores and the fact catalog are the real ones. The model is not: how well one
writes checks cannot be tested here.
"""

import asyncio
import importlib.util
import json
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import create_autospec

import pytest
from langchain_core.messages import AIMessage, ToolMessage
from langgraph.checkpoint.memory import InMemorySaver

from agent.advisories import AdvisoryMatcher, AdvisoryUpdater
from agent.assistant import Assistant, Redactor, build_tools
from agent.assistant.check_writing_guide import CHECK_WRITING_GUIDE, SAMPLE_CHECKS
from agent.assistant.prompt_builder import PromptBuilder
from agent.assistant.task_spec import TASK_TOOLS
from agent.checks import (
    Activation,
    ActivationState,
    Author,
    Check,
    CheckExample,
    CheckStore,
    CheckTrial,
    InterpretedLanguage,
)
from agent.probes import FactCatalog, FactSpec, FactType
from agent.results import CheckResult, Status
from agent.scan import Evaluator, Scanner
from agent.servers import ServerStore
from agent.snapshots import Collector, SnapshotStore

ROOT_LOGIN = 'fact("sshd.permit_root_login") == "yes"'
YES = {"facts": {"sshd.permit_root_login": "yes"}}
NO = {"facts": {"sshd.permit_root_login": "no"}}


@pytest.fixture(scope="module")
def first_catalog():
    """The facts every installation starts with (CHK-06), from the migration that adds them."""
    path = Path(__file__).parents[2] / "migrations/versions/0017_first_fact_catalog.py"
    spec = importlib.util.spec_from_file_location("first_catalog_for_checks", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return [
        FactSpec(name, probe, subject, FactType(kind), key, "", tuple(choices), False, why, root)
        for name, probe, subject, kind, key, choices, why, root in module.ENTRIES
    ]


@pytest.mark.parametrize(("kind", "source", "vulnerable", "safe"), SAMPLE_CHECKS)
def test_the_checks_the_model_is_shown_are_right(
    language, first_catalog, kind, source, vulnerable, safe
):
    judge = language(*first_catalog)
    catalog = {spec.name: spec for spec in first_catalog}
    judge.validate(source, catalog)
    examples = [
        CheckExample.from_model(status, {"facts": json.loads(facts)}, catalog)
        for status, facts in ((Status.VULNERABLE, vulnerable), (Status.OK, safe))
    ]
    judge.verify(Check("shown", source, Author.MODEL), examples)
    assert source in CHECK_WRITING_GUIDE


def test_the_rest_of_the_guide_is_right(language):
    """What it says in words, where a sample does not show it."""
    one = FactSpec("name", "file", "/x", FactType.TEXT, reason="x")
    assert '!(fact("name") in ["a", "b"])' in CHECK_WRITING_GUIDE
    language(one).validate('!(fact("name") in ["a", "b"])', {one.name: one})
    many = FactSpec("name", "file", "/x", FactType.TEXT, many=True, reason="x")
    for source in ('fact("name").any(x => x == "a")', 'fact("name").all(x => x != "a")'):
        method = source.partition(".")[2]
        assert f".{method}" in CHECK_WRITING_GUIDE
        language(many).validate(source, {many.name: many})
    numbers = [int(octal, 8) for octal in ("604", "640", "644", "7137")]
    assert numbers == [388, 416, 420, 0o7777 & ~416] and numbers[0] & 0o004


def test_whoever_can_write_checks_is_told_the_language(servers):
    """In the system prompt, so compaction never drops it. Tasks get it too (AGT-05)."""
    tools = build_tools(
        servers,
        create_autospec(FactCatalog, instance=True),
        create_autospec(CheckStore, instance=True),
        create_autospec(Scanner, instance=True),
    )
    prompt = PromptBuilder(tools).build(memory={"language": "ko"})
    assert prompt.count(CHECK_WRITING_GUIDE) == 1
    assert prompt.index(CHECK_WRITING_GUIDE) < prompt.index("<memory>\n")
    task = [tool for tool in tools if tool.name in TASK_TOOLS]
    assert CHECK_WRITING_GUIDE in PromptBuilder(task, "Write a check.").build()
    others = [tool for tool in tools if tool.name != "write_check"]
    assert "The check language" not in PromptBuilder(others).build()


@pytest.fixture
def desk(database, empty_database, first_catalog, interpreter, add_model, lab):
    """A conversation over real stores: say what the model calls, and get what it was told."""
    facts, checks = FactCatalog(database), CheckStore(database)
    servers = ServerStore(database)
    for spec in first_catalog:
        facts.add(spec)
    matcher = create_autospec(AdvisoryMatcher, instance=True)
    matcher.not_named.return_value = ()
    scanner = Scanner(
        servers,
        create_autospec(Collector, instance=True),
        SnapshotStore(database),
        create_autospec(AdvisoryUpdater, instance=True),
        Evaluator(matcher, checks, InterpretedLanguage(interpreter, facts)),
    )

    def talk(*calls):
        replies = [
            AIMessage("", tool_calls=[{"name": name, "args": args, "id": f"{name}-{n}"}])
            for n, (name, args) in enumerate(calls)
        ]
        assistant = Assistant(
            add_model("a", *replies, AIMessage("Done")),
            build_tools(servers, facts, checks, scanner),
            Redactor(servers),
            InMemorySaver(),
        )
        add_model.sent.clear()
        asyncio.run(assistant.ask("t", "Check that root cannot log in", user=None))
        return [m for m in add_model.sent[-1] if isinstance(m, ToolMessage)]

    with lab.serving() as server:
        servers.add(server)
    return talk, checks, facts


def write(source, vulnerable=YES, safe=NO, **more):
    examples = {"vulnerable_example": vulnerable, "safe_example": safe}
    return ("write_check", {"name": "root-login", "source": source, **examples, **more})


def test_a_refused_check_is_corrected_and_saved_as_a_draft(desk):
    talk, checks, _ = desk
    told = talk(
        write(f"{ROOT_LOGIN} and true"),
        write('fact("sshd.root_login") == "yes"'),
        write(f'{ROOT_LOGIN} && fact("sshd.password_authentication")'),
        write(ROOT_LOGIN, vulnerable=NO, safe=YES),
        write(ROOT_LOGIN),
    )
    assert [message.status for message in told] == ["error"] * 4 + ["success"]
    assert [message.content for message in told] == [
        "Rejected: Line 1, column 41: and was not expected here",
        "Rejected: Line 1, column 1: There is no fact sshd.root_login in the catalog",
        "Rejected: Example 1 could not be checked: it has no sshd.password_authentication",
        "Rejected: Example 1 should be vulnerable, not ok",
        "Saved root-login version 1 as a draft",
    ]
    assert [(c.source, c.author) for c in checks.all()] == [(ROOT_LOGIN, Author.MODEL)]
    assert checks.activation("root-login", 1) == Activation()


def test_a_fact_that_is_missing_is_proposed_and_not_used_yet(desk):
    talk, checks, facts = desk
    source = 'fact("sshd.allow_tcp_forwarding")'
    proposal = {
        "name": "sshd.allow_tcp_forwarding",
        "probe": "sshd",
        "subject": "",
        "value_type": "boolean",
        "key": "allowtcpforwarding",
        "reason": "Whether SSH forwards ports",
    }
    refused, proposed, still = talk(write(source), ("propose_fact", proposal), write(source))
    assert "There is no fact sshd.allow_tcp_forwarding in the catalog" in refused.content
    assert proposed.content.startswith("Proposed sshd.allow_tcp_forwarding.")
    assert still.content == refused.content and checks.all() == []
    assert [spec.name for spec in facts.proposals()] == ["sshd.allow_tcp_forwarding"]


def test_a_check_is_read_and_changed_as_a_new_version(desk):
    """In a new conversation, where the model has not seen the check. The version in use stays."""
    talk, checks, _ = desk
    talk(write(ROOT_LOGIN))
    seen = CheckResult("web1", "root-login", Status.VULNERABLE, version=1)

    checks.save_trial(CheckTrial(seen, True, datetime.now(UTC)))
    checks.activate("root-login", 1, "web1")

    both = f'{ROOT_LOGIN} && fact("sshd.password_authentication")'
    passwords = {"sshd.password_authentication": True}
    listed, read, saved, after = talk(
        ("list_checks", {}),
        ("read_check", {"name": "root-login"}),
        write(both, {"facts": YES["facts"] | passwords}, {"facts": NO["facts"] | passwords}),
        ("list_checks", {}),
    )
    first = {
        "name": "root-login",
        "version": 1,
        "written_by": "model",
        "state": "active on web1",
        "advisories": [],
    }
    assert json.loads(listed.content) == [first]
    assert json.loads(read.content) == first | {
        "source": ROOT_LOGIN,
        "examples": [
            {"expected": "vulnerable", **YES},
            {"expected": "ok", **NO},
        ],
    }
    assert saved.content == "Saved root-login version 2 as a draft"
    assert json.loads(after.content) == [first, first | {"version": 2, "state": "draft"}]
    assert checks.activation("root-login", 1) == Activation(ActivationState.ACTIVE, ("web1",))
    assert [check.version for check in checks.active_for("web1")] == [1]


def test_only_the_latest_draft_is_listed_and_an_older_one_can_be_read(desk):
    talk, _, _ = desk
    listed, older, missing = talk(
        write(ROOT_LOGIN),
        write(f"// Again.\n{ROOT_LOGIN}"),
        ("list_checks", {}),
        ("read_check", {"name": "root-login", "version": 1}),
        ("read_check", {"name": "telnet"}),
    )[2:]
    assert [each["version"] for each in json.loads(listed.content)] == [2]
    assert json.loads(older.content)["source"] == ROOT_LOGIN
    assert (missing.status, missing.content[:10]) == ("error", "Rejected: ")


def test_what_administrators_saw_is_not_told(desk):
    """AGT-04: a draft's verdict on a server is theirs alone."""
    talk, checks, _ = desk
    talk(write(ROOT_LOGIN))

    seen = CheckResult("web1", "root-login", Status.VULNERABLE, version=1)
    checks.save_trial(CheckTrial(seen, True, datetime.now(UTC)))
    listed, read = talk(("list_checks", {}), ("read_check", {"name": "root-login"}))
    assert "web1" not in listed.content + read.content
    assert "tri" not in " ".join(json.loads(read.content))
