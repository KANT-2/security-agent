import asyncio
import json
from unittest.mock import create_autospec

import pytest
from langchain_core.messages import AIMessage

from agent.assistant import Redactor, ResultSummarizer, TaskAgent
from agent.assistant.result_summarizer import summary_input
from agent.assistant.task_agent import ANSWER_TOOL
from agent.results import (
    CheckResult,
    Finding,
    FixStatus,
    ServerReport,
    Status,
    Unknown,
    UnknownReason,
)
from agent.servers import Server, ServerStore

USAGE = {"input_tokens": 7000, "output_tokens": 300, "total_tokens": 7300}
REPORTS = [
    ServerReport(
        "web1",
        (
            Finding(
                "web1",
                "CVE-2024-6387",
                "Debian:12",
                "openssh-server",
                "1:9.2p1-2",
                FixStatus.AVAILABLE,
                "1:9.2p1-2+deb12u3",
            ),
            Finding(
                "web1",
                "MAL-2025-1",
                "npm",
                "evil-pkg",
                "1.0.0",
                FixStatus.NONE,
                location="/srv/app/node_modules/evil-pkg",
                malicious=True,
            ),
        ),
        (CheckResult("web1", "ports", Status.VULNERABLE, "port 23 open", version=2),),
    ),
    ServerReport(
        "db1",
        (
            Finding(
                "db1",
                "CVE-2024-6387",
                "Debian:12",
                "openssh-server",
                "1:9.2p1-1",
                FixStatus.AVAILABLE,
                "1:9.2p1-2+deb12u3",
            ),
        ),
        unknowns=(Unknown("Debian packages", UnknownReason.PERMISSION_DENIED, "dpkg-query"),),
    ),
]


def answer(summary, usage=USAGE):
    call = {"name": ANSWER_TOOL, "args": {"summary": summary}, "id": "1"}
    return AIMessage("", tool_calls=[call], usage_metadata=usage)


@pytest.fixture
def summarizer():
    servers = create_autospec(ServerStore, instance=True)
    servers.all.return_value = [
        Server("web1", "10.0.0.1", "scan", "/key", "key"),
        Server("db1", "10.0.0.2", "scan", "/key", "key"),
    ]

    def make(spec, tokens=20_000):
        return ResultSummarizer(
            lambda budget: TaskAgent(spec, [], Redactor(servers), budget=budget), lambda: tokens
        )

    return make


def test_the_model_sees_results_counted_by_servers_and_nothing_that_names_them():
    """SEC-04: no server name, installed version, place or check detail."""
    text = summary_input(REPORTS)
    assert "CVE-2024-6387 Debian:12/openssh-server: fixed in 1:9.2p1-2+deb12u3 (servers: 2)" in text
    assert "MAL-2025-1 npm/evil-pkg: malicious package (servers: 1)" in text
    assert "ports (version 2): vulnerable (servers: 1)" in text
    assert "Debian packages: permission_denied (servers: 1)" in text
    assert text.startswith("Servers with new results: 2")
    for hidden in ("web1", "db1", "1:9.2p1-1 ", "/srv/app", "port 23", "dpkg-query"):
        assert hidden not in text


def test_the_summary_is_written_by_the_model_for_tasks(summarizer, add_model):
    add_model("a", answer("Patch openssh on 2 servers first."))
    summary = asyncio.run(summarizer("a:m1").summarize(REPORTS))
    assert (summary.text, summary.note, summary.spec) == (
        "Patch openssh on 2 servers first.",
        "",
        "a:m1",
    )
    sent = json.dumps([[m.content for m in call] for call in add_model.sent])
    for hidden in ("web1", "db1", "10.0.0.1", "/srv/app"):
        assert hidden not in sent


@pytest.mark.parametrize(
    ("spec", "replies", "note"),
    [
        (None, [], "no model is set for automatic tasks (VULN_AGENT_TASK_MODEL)"),
        ("a:m1", [RuntimeError("down")], "the model failed"),
        ("a:m1", [AIMessage("Here you go")], "the model did not answer in the expected form"),
        ("a:m1", [answer("   ")], "the model wrote nothing"),
    ],
)
def test_without_a_summary_the_note_says_why(summarizer, add_model, spec, replies, note):
    """MDL-04: no other model is tried."""
    add_model("a", *replies)
    summary = asyncio.run(summarizer(spec).summarize(REPORTS))
    assert (summary.text, summary.note, summary.spec) == ("", note, None)


def test_a_call_that_would_go_over_the_tokens_is_not_made(summarizer, add_model):
    """WEB-02: the results are posted without a summary, and say why."""
    add_model("a", answer("Never asked."))
    summary = asyncio.run(summarizer("a:m1", tokens=1_000).summarize(REPORTS))
    assert summary.note == "the results are too many to summarize in 1000 tokens"
    assert add_model.sent == []


def test_a_summary_whose_call_went_over_the_tokens_is_not_kept(summarizer, add_model):
    add_model("a", answer("Patch openssh."), answer("Patch openssh."))
    assert asyncio.run(summarizer("a:m1", tokens=7_300).summarize(REPORTS)).text
    summary = asyncio.run(summarizer("a:m1", tokens=7_299).summarize(REPORTS))
    assert (summary.text, summary.note) == ("", "the summary used 7300 tokens, more than 7299")


def test_many_results_are_listed_in_part_and_counted():
    many = [
        ServerReport(
            "web1",
            tuple(
                Finding("web1", f"CVE-2024-{n:04}", "npm", "pkg", "1", FixStatus.NONE)
                for n in range(80)
            ),
        )
    ]
    lines = summary_input(many).splitlines()
    assert lines[-1] == "- and 30 more"
    assert len([line for line in lines if line.startswith("- CVE-")]) == 50


def test_a_token_setting_that_cannot_be_used_leaves_no_summary(add_model):
    def tokens():
        raise ValueError("VULN_AGENT_SUMMARY_TOKENS must be at least 1")

    summarizer = ResultSummarizer(lambda budget: pytest.fail("no agent is made"), tokens)
    summary = asyncio.run(summarizer.summarize(REPORTS))
    assert summary.note == "VULN_AGENT_SUMMARY_TOKENS must be at least 1"
