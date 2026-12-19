import asyncio
import json
from unittest.mock import create_autospec

import pytest

from agent.assistant import build_tools
from agent.checks import Author, Check, CheckError, CheckStore
from agent.probes import FactCatalog, FactSpec, FactType
from agent.results import Status
from agent.scan import Scanner
from agent.servers import ServerError, ServerStore

PASSWORDS = FactSpec("sshd.password_authentication", "file", "/etc/ssh", FactType.BOOLEAN)
VULNERABLE = {"facts": {"sshd.password_authentication": True}}
SAFE = {"facts": {"sshd.password_authentication": False}}


@pytest.fixture
def parts():
    servers = create_autospec(ServerStore, instance=True)
    facts = create_autospec(FactCatalog, instance=True)
    facts.all.return_value = [PASSWORDS]
    checks = create_autospec(CheckStore, instance=True)
    checks.save.side_effect = lambda check, examples: Check(
        check.name, check.source, check.author, 4
    )
    scanner = create_autospec(Scanner, instance=True)
    scanner.root_requests.return_value = []
    return servers, facts, checks, scanner


@pytest.fixture
def call(parts):
    tools = {tool.name: tool for tool in build_tools(*parts)}
    return lambda tool, /, **arguments: asyncio.run(tools[tool].ainvoke(arguments))


def test_tools_cannot_register_activate_or_change_anything(parts):
    """SRV-01, SRV-04, AGT-04, CHK-06: no tool registers, activates, removes or changes facts."""
    names = [tool.name for tool in build_tools(*parts)]
    assert names == [
        "list_servers",
        "list_facts",
        "scan_server",
        "write_check",
        "run_check",
        "request_activation",
        "propose_fact",
    ]


def test_unregistered_server_is_rejected(parts, call):
    servers, _, _, scanner = parts
    error = ServerError("Unknown server '10.0.0.1'")
    servers.get.side_effect = scanner.scan.side_effect = scanner.run_check.side_effect = error
    for name, arguments in (
        ("scan_server", {}),
        ("run_check", {"name": "ports"}),
        ("request_activation", {"name": "ports", "version": 1}),
    ):
        assert call(name, server="10.0.0.1", **arguments) == "Rejected: Unknown server '10.0.0.1'"


def test_written_checks_are_verified_drafts_by_the_model(parts, call):
    _, _, checks, scanner = parts
    reply = call(
        "write_check",
        name="passwords",
        source="source",
        vulnerable_example=VULNERABLE,
        safe_example=SAFE,
        author="admin",
    )
    assert reply == "Saved passwords version 4 as a draft"
    check = Check("passwords", "source", Author.MODEL)
    scanner.language.validate.assert_called_once_with("source", {PASSWORDS.name: PASSWORDS})
    [(verified, examples)] = [call.args for call in scanner.language.verify.call_args_list]
    assert verified == check
    assert [e.expected for e in examples] == [Status.VULNERABLE, Status.OK]
    assert [e.snapshot.facts for e in examples] == [VULNERABLE["facts"], SAFE["facts"]]
    # The examples are kept for the administrator to see before activating (SRV-04).
    checks.save.assert_called_once_with(check, examples)


@pytest.mark.parametrize("failure", ["validate", "verify", "example"])
def test_check_that_fails_verification_is_not_saved(parts, call, failure):
    """AGT-04: the model is told why."""
    _, _, checks, scanner = parts
    safe = SAFE
    if failure == "example":
        safe = {"facts": {"sshd.password_authentication": "no"}}
    else:
        getattr(scanner.language, failure).side_effect = CheckError("Example 2 should be ok")
    reply = call(
        "write_check",
        name="passwords",
        source="s",
        vulnerable_example=VULNERABLE,
        safe_example=safe,
    )
    assert reply.startswith("Rejected: ")
    checks.save.assert_not_called()


def test_facts_are_listed_without_values(parts, call):
    _, facts, _, _ = parts
    facts.all.return_value = [
        FactSpec("ssh.mode", "file", "/etc/ssh", FactType.CHOICE, key="mode", choices=("a", "b"))
    ]
    assert call("list_facts") == [
        {"name": "ssh.mode", "value_type": FactType.CHOICE, "many": False, "choices": ["a", "b"]}
    ]


def test_the_model_is_told_that_a_mode_is_permission_bits(parts, call):
    """So the examples it writes hold 416 for 0o640 (2026-12-19)."""
    _, facts, _, _ = parts
    facts.all.return_value = [
        FactSpec("shadow.mode", "file", "/etc/shadow", FactType.NUMBER, key="mode")
    ]
    assert call("list_facts") == [
        {
            "name": "shadow.mode",
            "value_type": FactType.NUMBER,
            "many": False,
            "meaning": "permission bits as a number: 0o640 is 416",
        }
    ]


def test_text_facts_alone_reach_the_model_as_text(parts):
    """LangChain sends a list of dicts typed "text" as content blocks, which hold no text."""
    _, facts, _, _ = parts
    facts.all.return_value = [
        FactSpec("motd.banner", "file", "/etc/motd", FactType.TEXT, reason="Banner wording")
    ]
    [listing] = [tool for tool in build_tools(*parts) if tool.name == "list_facts"]
    call = {"type": "tool_call", "name": "list_facts", "args": {}, "id": "1"}
    message = asyncio.run(listing.ainvoke(call))
    assert json.loads(message.content) == [
        {"name": "motd.banner", "value_type": "text", "many": False}
    ]


def test_proposed_fact_waits_for_the_administrator(parts, call):
    _, facts, _, _ = parts
    reply = call(
        "propose_fact",
        name="sshd.password_authentication",
        probe="file",
        subject="/etc/ssh/sshd_config",
        value_type="boolean",
        key="PasswordAuthentication",
        parser="sshd_config",
    )
    assert reply.startswith("Proposed sshd.password_authentication")
    [(spec,)] = [call.args for call in facts.propose.call_args_list]
    assert (spec.type, spec.root, spec.secret) == (FactType.BOOLEAN, False, False)
    facts.add.assert_not_called()
    facts.accept.assert_not_called()

    reply = call("propose_fact", name="x", probe="file", subject="/x", value_type="blob")
    assert reply.startswith("Rejected: Unknown value type 'blob'")


@pytest.mark.skip(reason="SEC-04: to do")
def test_requests_while_writing_checks_hold_no_snapshot_values():
    """With a test password in a test server's snapshot, no request to the model contains it."""
    raise NotImplementedError
