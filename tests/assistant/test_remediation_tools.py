"""The agent reads impacts and runbooks, and can run, install or restart nothing (#62)."""

import asyncio
import re
import threading
from pathlib import Path
from unittest.mock import Mock, create_autospec

import pytest
from langgraph.checkpoint.memory import InMemorySaver

from agent import application as application_module
from agent.advisories import VulnerabilityText
from agent.application import Application
from agent.assistant import fix_list_tool, remediation_tools
from agent.assistant.system_prompt import ROLE
from agent.remediation import (
    NOT_IN_CONVERSATION,
    Impact,
    ImpactAnalyzer,
    NoUpgradeTester,
    Remediation,
    Restart,
    RunbookWriter,
    ServerImpact,
    Simulation,
    SimulationOutcome,
    UpgradeAnalyzer,
    UpgradeTester,
    UpgradeTestStore,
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


class CountingTester(UpgradeTester):
    """Stands for a container runtime: counts the simulations it is asked for."""

    def __init__(self):
        self.simulated = 0

    def simulate(self, target):
        self.simulated += 1
        return Simulation(SimulationOutcome.PASSED, image="debian:12")


@pytest.fixture
def tester():
    return CountingTester()


@pytest.fixture
def tools(tester):
    servers = create_autospec(ServerStore, instance=True)

    def get(name):
        if name != "web1":
            raise ServerError(f"No server is registered as {name}")
        return Server(name, ADDRESS, "scan", Path("/keys/scan"), "ssh-ed25519 AAAA")

    servers.get.side_effect = get
    impacts = create_autospec(ImpactAnalyzer, instance=True)
    impacts.analyze.return_value = [IMPACT]
    impacts.not_settled.return_value = []
    remediation = Remediation(
        servers,
        impacts,
        RunbookWriter(UpgradeAnalyzer(tester)),
        stored_runbooks=RunbookWriter(UpgradeAnalyzer(NoUpgradeTester(NOT_IN_CONVERSATION))),
    )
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
        "list_checks",
        "list_facts",
        "list_servers",
        "propose_fact",
        "read_check",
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


def test_impact_says_that_the_data_gives_no_reason_rather_than_leaving_one_to_be_made_up(tools):
    text = _call(tools["explain_impact"], advisory_id="CVE-2024-6387")
    assert text.endswith(
        "What the vulnerability data says of it:\nnothing: do not make up a reason"
    )


def test_impact_tells_why_in_the_words_of_the_data(tools, monkeypatch):
    said = VulnerabilityText("CVE-2024-6387", details="A race in sshd.\u202e" + "x" * 9000)
    monkeypatch.setattr(Remediation, "about", lambda *_: said)
    text = _call(tools["explain_impact"], advisory_id="CVE-2024-6387")
    assert "A race in sshd." in text
    # Hidden characters and endless text of others do not reach the model as they are (SEC-06).
    assert "\u202e" not in text and len(text) < 6000


def test_runbook_comes_as_code_wrote_it(tools):
    text = _call(tools["get_runbook"], advisory_id="CVE-2024-6387", server="web1")
    assert text.startswith("# CVE-2024-6387 on web1\n")
    assert "The agent runs none of this." in text
    assert "## Upgrade" not in text or "```sh" in text
    assert ADDRESS not in text


def test_conversation_starts_no_upgrade_simulation(tools, tester):
    text = _call(tools["get_runbook"], advisory_id="CVE-2024-6387", server="web1")
    assert tester.simulated == 0
    assert f"- Upgrade test: unknown: {NOT_IN_CONVERSATION}" in text


def test_conversation_shows_a_kept_simulation(tester):
    servers = create_autospec(ServerStore, instance=True)
    servers.get.side_effect = lambda name: Server(
        name, ADDRESS, "scan", Path("/keys/scan"), "ssh-ed25519 AAAA"
    )
    impacts = create_autospec(ImpactAnalyzer, instance=True)
    impacts.analyze.return_value = [IMPACT]
    impacts.not_settled.return_value = []
    kept = create_autospec(UpgradeTestStore, instance=True)
    kept.get.return_value = Simulation(SimulationOutcome.PASSED, image="debian:12")
    remediation = Remediation(
        servers,
        impacts,
        RunbookWriter(UpgradeAnalyzer(tester, kept)),
        stored_runbooks=RunbookWriter(UpgradeAnalyzer(NoUpgradeTester(NOT_IN_CONVERSATION), kept)),
    )
    [get_runbook] = [t for t in remediation_tools(remediation) if t.name == "get_runbook"]
    text = _call(get_runbook, advisory_id="CVE-2024-6387", server="web1")
    assert "- Upgrade test: passed in debian:12" in text
    assert tester.simulated == 0


def test_a_bug_is_not_shown_as_a_rejection(tools, monkeypatch):
    remediation_error = KeyError("x")
    impacts = tools["explain_impact"]
    monkeypatch.setattr(Remediation, "impact", Mock(side_effect=remediation_error))
    with pytest.raises(KeyError):
        _call(impacts, advisory_id="CVE-2024-6387")


def test_runbook_of_an_unregistered_server_is_rejected(tools):
    text = _call(tools["get_runbook"], advisory_id="CVE-2024-6387", server=ADDRESS)
    assert text == f"Rejected: No server is registered as {ADDRESS}"


def test_unknown_vulnerability_is_rejected(tools):
    text = _call(tools["explain_impact"], advisory_id="CVE-2000-0001")
    assert text == "Rejected: No registered server has CVE-2000-0001 unresolved"


def test_the_model_is_told_to_keep_the_runbooks_commands():
    assert "Pass on a runbook's commands exactly as get_runbook gave them." in ROLE


@pytest.mark.parametrize("name", ["explain_impact", "get_runbook", "list_fixes"])
def test_working_out_a_fix_holds_up_nobody_else(name):
    """It takes long on a server with many findings, and the page and its shells share the loop."""
    on_loop = []

    def slow(*_, **__):
        on_loop.append(threading.current_thread() is threading.main_thread())
        raise ServerError("stop here")

    remediation = create_autospec(Remediation, instance=True)
    remediation.impact.side_effect = lambda _: slow_impact(on_loop)
    remediation.about.return_value = VulnerabilityText("CVE-1")
    remediation.runbooks_for.side_effect = slow
    remediation.fixes_of.side_effect = slow
    tools = [*remediation_tools(remediation), fix_list_tool(remediation, "web1")]
    [tool] = [each for each in tools if each.name == name]
    given = {"advisory_id": "CVE-1", "server": "web1"}
    _call(tool, **{key: given[key] for key in tool.args if key in given})
    assert on_loop == [False]


def slow_impact(on_loop):
    on_loop.append(threading.current_thread() is threading.main_thread())
    return IMPACT
