import asyncio
import json
from dataclasses import replace
from unittest.mock import create_autospec

import pytest
from langchain_core.messages import AIMessage

from agent.assistant import Redactor, ResultSummarizer, TaskAgent
from agent.assistant.result_summarizer import SAFETY_CLAIM, summary_input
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


@pytest.mark.parametrize(
    "text",
    ["Nothing to worry about: the servers are safe.", "openssh-server는 이상 없어요."],
)
def test_a_summary_that_calls_safe_what_the_results_did_not_is_left_out(
    summarizer, add_model, text
):
    """AGT-02: the results are posted without it, and say why."""
    add_model("a", answer(text))
    summary = asyncio.run(summarizer("a:m1").summarize(REPORTS))
    assert (summary.text, summary.note) == ("", SAFETY_CLAIM)


@pytest.mark.parametrize(
    "text",
    [
        "Upgrade openssh-server on 2 servers. Once a new scan shows it fixed, they are safe.",
        "서버 2대에 취약점이 있고, 지금 고칠 수 있는 취약점은 없습니다.",
    ],
)
def test_a_summary_may_speak_of_fixes(summarizer, add_model, text):
    add_model("a", answer(text))
    assert asyncio.run(summarizer("a:m1").summarize(REPORTS)).text == text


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


def finding(server, advisory, package, fix, fixed=None, *, malicious=False, location=None):
    return Finding(
        server, advisory, "Debian:13", package, "1", fix, fixed, location, malicious=malicious
    )


def test_totals_count_what_the_cut_lists_leave_out():
    """The first scheduled scan of 2026-12-22: 298 fixable findings were cut from the list
    behind 1,526 without a fix that came first by text, and the summary said none were fixable.
    """
    findings = [
        *(finding("s1", f"CVE-2020-{n:05}", "aaa", FixStatus.NONE) for n in range(1526)),
        *(
            finding("s1", f"CVE-2025-{n:05}", "linux", FixStatus.AVAILABLE, "6.12.122-1")
            for n in range(293)
        ),
        *(
            finding("s1", f"CVE-2026-{n:05}", "sudo", FixStatus.AVAILABLE, "1.9.16p2-3+deb13u1")
            for n in range(5)
        ),
    ]
    text = summary_input([ServerReport("s1", tuple(findings))])
    assert "Vulnerabilities: 1824 findings, one for each vulnerable package" in text
    assert "- malicious packages: 0\n- fix available: 298\n- no fix yet: 1526\n" in text
    assert (
        "Fix available, by package and fixed version, most first:\n"
        "- Debian:13/linux: 293 findings fixed in 6.12.122-1 (servers: 1)\n"
        "- Debian:13/sudo: 5 findings fixed in 1.9.16p2-3+deb13u1 (servers: 1)\n"
    ) in text
    listed = text.split("Vulnerabilities, most urgent first:\n")[1].splitlines()
    assert len(listed) == 51
    assert all("/linux: fixed in 6.12.122-1" in line for line in listed[:50])
    assert listed[50] == "- and 1774 more, not shown; the totals above count them"


def test_totals_name_no_malicious_package_and_no_fix_when_there_are_none():
    text = summary_input([ServerReport("s1", (finding("s1", "CVE-1", "a", FixStatus.NONE),))])
    assert "- malicious packages: 0\n- fix available: 0\n- no fix yet: 1" in text
    assert "Fix available, by package" not in text
    assert "not shown" not in text


def test_findings_are_counted_on_each_server_and_in_each_place():
    one = finding("s1", "CVE-1", "a", FixStatus.AVAILABLE, "2")
    reports = [
        ServerReport("s1", (one, replace(one, location="/srv/b"))),
        ServerReport("s2", (replace(one, server="s2"),)),
    ]
    text = summary_input(reports)
    assert "Vulnerabilities: 3 findings," in text
    assert "so one on two servers counts twice" in text
    assert "- Debian:13/a: 3 findings fixed in 2 (servers: 2)" in text
    assert "- CVE-1 Debian:13/a: fixed in 2 (servers: 2)" in text


def test_the_most_urgent_findings_come_first_and_then_by_text():
    findings = (
        finding("s1", "CVE-0", "none", FixStatus.NONE),
        finding("s1", "CVE-1", "range", FixStatus.NO_RANGE),
        finding("s1", "CVE-2", "upstream", FixStatus.UPSTREAM, "3"),
        finding("s1", "CVE-3", "pro", FixStatus.UBUNTU_PRO_ONLY),
        finding("s1", "CVE-4", "fixed", FixStatus.AVAILABLE, "2"),
        finding("s1", "MAL-9", "evil", FixStatus.NONE, malicious=True),
        finding("s1", "CVE-5", "bare", FixStatus.AVAILABLE),
    )
    text = summary_input([ServerReport("s1", findings)])
    listed = text.split("Vulnerabilities, most urgent first:\n")[1].splitlines()
    assert [line.split(" ")[1] for line in listed] == [
        "MAL-9",
        "CVE-4",
        "CVE-5",
        "CVE-3",
        "CVE-2",
        "CVE-0",
        "CVE-1",
    ]
    assert "- CVE-5 Debian:13/bare: fix available (servers: 1)" in listed
    assert "- Debian:13/bare: 1 finding with a fix, version not given (servers: 1)" in text
    totals = text.split("leave out:\n")[1].split("\n\n")[0]
    assert totals.splitlines() == [
        "- malicious packages: 1",
        "- fix available: 2",
        "- fixed in Ubuntu Pro only: 1",
        "- fixed upstream, maybe not in the repository yet: 1",
        "- no fix yet: 1",
        "- no fix known (NVD gives no version range): 1",
    ]
    assert summary_input([ServerReport("s1", findings[::-1])]) == text


def test_many_groups_are_cut_after_the_largest():
    findings = tuple(
        finding("s1", f"CVE-{p}-{n}", f"p{p:02}", FixStatus.AVAILABLE, "2")
        for p in range(60)
        for n in range(1 + p % 3)
    )
    text = summary_input([ServerReport("s1", findings)])
    groups = text.split("most first:\n")[1].split("\n\n")[0].splitlines()
    assert groups[0] == "- Debian:13/p02: 3 findings fixed in 2 (servers: 1)"
    assert groups[50] == "- and 10 more groups, not shown; the totals above count them"


def test_check_and_unknown_lists_are_cut_with_their_totals():
    checks = tuple(CheckResult("s1", f"c{n:02}", Status.OK, "", version=1) for n in range(60)) + (
        CheckResult("s1", "z", Status.VULNERABLE, "", version=1),
    )
    unknowns = tuple(Unknown(f"place {n:02}", UnknownReason.TIMED_OUT) for n in range(55))
    text = summary_input([ServerReport("s1", (), checks, unknowns)])
    listed = text.split("vulnerable first:\n")[1].split("\n\n")[0].splitlines()
    assert "Checks: 61 results, one for each check on each server" in text
    assert "(vulnerable: 1, unknown: 0, ok: 60)" in text
    assert listed[0] == "- z (version 1): vulnerable (servers: 1)"
    assert listed[50] == "- and 11 more, not shown; the totals above count them"
    assert "Could not check: 55, one for each thing on each server:" in text
    assert text.endswith("- and 5 more, not shown; the totals above count them")


def test_a_token_setting_that_cannot_be_used_leaves_no_summary(add_model):
    def tokens():
        raise ValueError("VULN_AGENT_SUMMARY_TOKENS must be at least 1")

    summarizer = ResultSummarizer(lambda budget: pytest.fail("no agent is made"), tokens)
    summary = asyncio.run(summarizer.summarize(REPORTS))
    assert summary.note == "VULN_AGENT_SUMMARY_TOKENS must be at least 1"
