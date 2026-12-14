import asyncio
from unittest.mock import create_autospec

import pytest

from agent.assistant import build_tools
from agent.checks import Author, Check, CheckError, CheckStore
from agent.scan import Scanner
from agent.servers import ServerError, ServerStore


@pytest.fixture
def parts():
    scanner = create_autospec(Scanner, instance=True)
    return create_autospec(ServerStore, instance=True), create_autospec(CheckStore), scanner


@pytest.fixture
def call(parts):
    tools = {tool.name: tool for tool in build_tools(*parts)}
    return lambda tool, /, **arguments: asyncio.run(tools[tool].ainvoke(arguments))


def test_tools_cannot_register_approve_or_change_anything(parts):
    names = [tool.name for tool in build_tools(*parts)]
    assert names == ["list_servers", "scan_server", "write_check", "run_check", "schedule_check"]


def test_unregistered_server_is_rejected(parts, call):
    servers, _, scanner = parts
    servers.get.side_effect = scanner.scan.side_effect = ServerError("Unknown server '10.0.0.1'")
    for name, arguments in (("scan_server", {}), ("schedule_check", {"name": "ports"})):
        assert call(name, server="10.0.0.1", **arguments) == "Rejected: Unknown server '10.0.0.1'"


def test_written_checks_always_count_as_written_by_the_model(parts, call):
    _, checks, scanner = parts
    assert call("write_check", name="ports", source="source", author="admin") == "Saved ports"
    checks.save.assert_called_once_with(Check("ports", "source", Author.MODEL))

    scanner.language.validate.side_effect = CheckError("line 1")
    assert call("write_check", name="other", source="bad") == "Rejected: line 1"
    checks.save.assert_called_once()
