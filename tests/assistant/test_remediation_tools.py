"""The agent reads impacts and runbooks, and can run, install or restart nothing (#62)."""

import asyncio
import re
from pathlib import Path
from unittest.mock import create_autospec

import pytest
from langgraph.checkpoint.memory import InMemorySaver

from agent import application as application_module
from agent.application import Application
from agent.assistant import remediation_tools
from agent.assistant.system_prompt import ROLE
from agent.remediation import (
    Impact,
    ImpactAnalyzer,
    NoUpgradeTester,
    Remediation,
    Restart,
    RunbookWriter,
    ServerImpact,
    UpgradeAnalyzer,
)
from agent.results import FixStatus
from agent.servers import Server, ServerError, ServerStore

ADDRESS = "10.0.0.5"
IMPACT = Impact(
    "CVE-2024-6387",
    (
        ServerImpact(
            "web1",
            "Debian:12",
            "openssh",
            "1:9.2p1-2+deb12u2",
            FixStatus.AVAILABLE,
            "1:9.2p1-2+deb12u3",
            None,
            Restart.SERVICES,
        ),
    ),
)
# What a tool that changes a server would be called.
CHANGES = re.compile(r"install|upgrade|restart|reboot|apply|exec|fix|shell|command|run_(?!check)")


@pytest.fixture
def tools():
    servers = create_autospec(ServerStore, instance=True)

    def get(name):
        if name != "web1":
            raise ServerError(f"No server is registered as {name}")
        return Server(name, ADDRESS, "scan", Path("/keys/scan"), "ssh-ed25519 AAAA")

    servers.get.side_effect = get
    impacts = create_autospec(ImpactAnalyzer, instance=True)
    impacts.analyze.return_value = [IMPACT]
    remediation = Remediation(servers, impacts, RunbookWriter(UpgradeAnalyzer(NoUpgradeTester())))
    return {tool.name: tool for tool in remediation_tools(remediation)}


def _call(tool, **arguments):
    return asyncio.run(tool.ainvoke(arguments))


def test_agent_tools_can_run_install_or_restart_nothing(tmp_path, database, monkeypatch):
    built = {}

    def capture(model, tools, *args, **kwargs):
        built["tools"] = [tool.name for tool in tools]

    monkeypatch.setattr(application_module, "Assistant", capture)
    Application(tmp_path, database).assistant("a:model", InMemorySaver())
    assert sorted(built["tools"]) == [
        "explain_impact",
        "get_runbook",
        "list_facts",
        "list_servers",
        "propose_fact",
        "request_activation",
        "run_check",
        "scan_server",
        "write_check",
    ]
    assert not [name for name in built["tools"] if CHANGES.search(name)]


def test_impact_names_servers_without_their_address(tools):
    text = _call(tools["explain_impact"], advisory_id="CVE-2024-6387")
    assert text.startswith("CVE-2024-6387 (vulnerability): 1 server(s)")
    assert "web1" in text
    assert ADDRESS not in text


def test_runbook_comes_as_code_wrote_it(tools):
    text = _call(tools["get_runbook"], advisory_id="CVE-2024-6387", server="web1")
    assert text.startswith("# CVE-2024-6387 on web1\n")
    assert "The agent runs none of this." in text
    assert "## Upgrade" not in text or "```sh" in text
    assert ADDRESS not in text


def test_runbook_of_an_unregistered_server_is_rejected(tools):
    text = _call(tools["get_runbook"], advisory_id="CVE-2024-6387", server=ADDRESS)
    assert text == f"Rejected: No server is registered as {ADDRESS}"


def test_unknown_vulnerability_is_rejected(tools):
    text = _call(tools["explain_impact"], advisory_id="CVE-2000-0001")
    assert text == "Rejected: No registered server has CVE-2000-0001 unresolved"


def test_the_model_is_told_to_keep_the_runbooks_commands():
    assert "Pass on a runbook's commands exactly as get_runbook gave them." in ROLE
