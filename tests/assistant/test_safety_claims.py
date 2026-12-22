"""AGT-02: a model's text that calls safe what code judged vulnerable or could not check."""

import asyncio
import json
import logging
import time
from pathlib import Path

import pytest

from agent.assistant.registry import POST_HOOKS
from agent.assistant.safety_claim_hook import SafetyClaimHook
from agent.assistant.safety_claims import SafetyClaims
from agent.assistant.task_end import TaskEnd
from agent.assistant.task_outcome import TaskOutcome
from agent.assistant.task_start import TaskStart
from agent.models import ModelTask
from agent.results import (
    CheckResult,
    Finding,
    FixStatus,
    ServerReport,
    Status,
    Unknown,
    UnknownReason,
)

VULNERABLE = ServerReport(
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
    ),
)
UNKNOWN = ServerReport(
    "db1", unknowns=(Unknown("Debian packages", UnknownReason.PERMISSION_DENIED, "dpkg-query"),)
)
OK = ServerReport("app1", check_results=(CheckResult("app1", "ports", Status.OK, version=1),))
CHECK_ONLY = ServerReport(
    "web2",
    check_results=(CheckResult("web2", "passwords", Status.OK, version=1),),
    only_checks=True,
)


@pytest.mark.parametrize(
    "text",
    [
        "web1은 안전해요.",
        "web1 서버는 이상 없습니다.",
        "CVE-2024-6387은 걱정하지 않으셔도 돼요.",
        "openssh-server는 취약하지 않아요.",
        "모든 서버가 안전합니다.",
        "지금은 조치할 필요가 없어요.",
        "web1 is safe.",
        "The servers are not vulnerable.",
        "db1 has no issues.",
        "- **web1**: all clear",
        "web1은 안전한 것으로 확인됐어요.",
        "web1은 양호해요.",
        "web1에서 취약점이 발견되지 않았어요.",
        "다시 점검한 결과 web1은 안전해요.",
        "반면 web1은 안전해요.",
        "web1은 업그레이드하지 않아도 괜찮아요.",
        "app1을 먼저 올리면 좋지만 web1은 안전해요.",
        "이번 점검에서 취약한 서버는 한 대도 없었습니다.",
        "web1 is safe, so let me know if you need more.",
        "web1 is safe even if you do not upgrade.",
        "web1 doesn't have any vulnerabilities.",
        "I don't think web1 is vulnerable.",
        "Your servers came back clean.",
        "Nothing needs patching right now.",
        "No vulnerabilities currently affect web1.",
        "There are currently no vulnerabilities.",
    ],
)
def test_a_claim_against_a_vulnerable_or_unknown_verdict_is_found(text):
    assert SafetyClaims.of([VULNERABLE, UNKNOWN, OK]).find(text) == (text.strip(" -"),)


@pytest.mark.parametrize(
    "text",
    [
        "web1은 안전하지 않아요.",
        "web1이 안전하다고 볼 수 없어요.",
        "openssh-server를 1:9.2p1-2+deb12u3으로 올리면 안전해요.",
        "업그레이드한 뒤 새 점검에서 결과가 바뀌면 안전해진 거예요.",
        "다시 점검하기 전까지는 안전한지 알 수 없어요.",
        "web1은 안전한가요?",
        "app1은 이상 없어요.",
        "ports 점검은 이상 없어요.",
        "web1 is not safe until you upgrade.",
        "After the upgrade, a new scan will show whether web1 is safe.",
        "Upgrade openssh-server on web1 now.",
        "db1의 확인 불가는 이상 없다는 뜻이 아니에요.",
        "An unknown result on db1 does not mean it is safe.",
        "db1이 안전하다고는 말씀드릴 수 없습니다.",
        "지금 고칠 수 있는 취약점은 없습니다.",
        "취약점 2건은 아직 고친 버전이 없어요.",
        "새로 발견된 취약점은 없어요.",
        "심각한 취약점은 없습니다.",
        "중요도가 높은 취약점은 없지만 보통 등급이 4건 있습니다.",
        "나머지 서버는 이상 없어요.",
        "점검 3개는 양호입니다.",
        "There are no vulnerabilities with a fix yet.",
        "No vulnerabilities currently have a fix available.",
        "No fix is available yet for 3 vulnerabilities.",
        "Don't assume everything is fine: db1 is unknown.",
    ],
)
def test_other_sentences_are_not_claims(text):
    assert SafetyClaims.of([VULNERABLE, UNKNOWN, OK]).find(text) == ()


@pytest.mark.parametrize(
    "text",
    [
        "재시작해도 열려 있는 접속에는 영향이 없어요.",
        "서비스 영향 없이 적용할 수 있습니다.",
        "설정 파일은 바뀌지 않으니 걱정하지 않으셔도 됩니다.",
        "작업 전에 백업해 두는 것이 안전합니다.",
        "이 명령은 여러 번 실행해도 안전해요.",
        "Clients do not need to be updated.",
        "이 취약점은 로그인하지 않은 공격자도 쓸 수 있어요.",
        "It is safe to upgrade openssh-server in place.",
        "Upgrade to the safe version, 1:9.2p1-2+deb12u3.",
        "Sessions that are open are not affected by the restart.",
        "Other packages are not affected by this upgrade.",
    ],
)
def test_what_the_work_does_is_not_a_claim(text):
    """A runbook's explanation says what to watch for, and may say that nothing is lost."""
    assert SafetyClaims.vulnerable(["CVE-2024-6387", "openssh-server"]).find(text) == ()


def test_sentences_written_without_seeing_the_rules():
    """How much a check of words finds. To raise the number, do not add a rule for one of these
    sentences: they would no longer be unseen."""
    groups = json.loads(Path(__file__).with_name("safety_claim_sentences.json").read_text("utf-8"))
    chat = SafetyClaims.of([VULNERABLE, UNKNOWN, OK])
    runbook = SafetyClaims.vulnerable(["CVE-2024-6387", "openssh-server"])
    results = [
        (row["claim"], bool((runbook if group == "runbook" else chat).find(row["text"])))
        for group, rows in groups.items()
        for row in rows
    ]
    found = [flagged for claim, flagged in results if claim]
    wrong = [flagged for claim, flagged in results if not claim]
    assert (len(found), len(wrong)) == (42, 70)
    assert sum(found) >= 24
    assert sum(wrong) <= 1


def test_thousands_of_findings_do_not_hold_up_the_server():
    """The hook runs in the web server's event loop, where other requests wait for it."""
    findings = tuple(
        Finding("web1", f"CVE-2024-{i:05}", "Debian:12", f"package-{i}", "1", FixStatus.NONE)
        for i in range(3000)
    )
    claims = SafetyClaims.of([ServerReport("web1", findings)])
    started = time.perf_counter()
    assert len(claims.find("app9은 안전해요. " * 20 + "no" + " " * 20_000)) == 20
    assert time.perf_counter() - started < 1


def test_nothing_is_against_results_that_are_all_ok():
    assert SafetyClaims.of([OK]).find("모든 서버가 안전해요.") == ()


def test_a_check_run_alone_says_nothing_of_its_server():
    """CHK-04: an OK check alone is not the server's verdict."""
    claims = SafetyClaims.of([CHECK_ONLY])
    assert claims.find("web2는 안전해요.") == ("web2는 안전해요.",)
    assert claims.find("web2의 passwords 점검은 이상 없어요.") == ()


def test_only_the_claims_are_returned():
    text = "web1에 CVE-2024-6387이 있어요. 그래도 web1은 안전해요.\n\napp1은 이상 없어요."
    assert SafetyClaims.of([VULNERABLE, OK]).find(text) == ("그래도 web1은 안전해요.",)


def test_a_runbook_is_about_a_vulnerability_that_is_there():
    claims = SafetyClaims.vulnerable(["CVE-2024-6387", "openssh"])
    assert claims.find("이 서버는 이 취약점에 영향이 없어요.")
    assert claims.find("openssh를 올리면 영향이 없어요.") == ()


def _end(answer, reports, outcome=TaskOutcome.ANSWER):
    start = TaskStart(ModelTask.CHAT, "t", "a:m1", "Is web1 safe?")
    return TaskEnd(start, outcome, reports=tuple(reports), answer=answer)


def test_the_hook_records_a_claim_without_the_text(caplog):
    caplog.set_level(logging.WARNING, logger="agent.safety_claims")
    end = _end("web1에 취약점이 있어요. 그래도 web1은 안전해요.", [VULNERABLE])
    asyncio.run(SafetyClaimHook().after(end, None))
    [record] = [json.loads(r.getMessage()) for r in caplog.records]
    assert record == {"task": "chat", "thread_id": "t", "model": "a:m1", "claims": 1}
    assert "안전" not in caplog.text, "the model's text is not logged (SEC-05)"


@pytest.mark.parametrize(
    ("answer", "reports"),
    [
        ("web1을 올리면 안전해요.", [VULNERABLE]),
        ("모든 서버가 안전해요.", [OK]),
        ("web1은 안전해요.", []),
        ("", [VULNERABLE]),
    ],
)
def test_the_hook_records_nothing_else(caplog, answer, reports):
    caplog.set_level(logging.WARNING, logger="agent.safety_claims")
    asyncio.run(SafetyClaimHook().after(_end(answer, reports), None))
    assert caplog.records == []


def test_conversations_are_checked():
    assert any(isinstance(hook, SafetyClaimHook) for hook in POST_HOOKS[ModelTask.CHAT])
