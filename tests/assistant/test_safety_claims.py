"""AGT-02: a model's text that calls safe what code judged vulnerable or could not check."""

import asyncio
import json
import logging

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
    ],
)
def test_other_sentences_are_not_claims(text):
    assert SafetyClaims.of([VULNERABLE, UNKNOWN, OK]).find(text) == ()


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
