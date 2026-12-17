import pytest

from agent.results import (
    CheckResult,
    Finding,
    FixStatus,
    ServerReport,
    Status,
    Unknown,
    UnknownReason,
)

FINDING = Finding("web1", "DSA-5724-1", "Debian:12", "openssh", "1:9.2p1-2", FixStatus.AVAILABLE)
UNKNOWN = Unknown("advisories", UnknownReason.ADVISORIES_OUTDATED)


def result(status):
    return CheckResult("web1", "ports", status, version=1)


def test_incomplete_scan_without_findings_is_unknown():
    """Any unknown without a vulnerability gives UNKNOWN, never OK."""
    assert ServerReport("web1", unknowns=(UNKNOWN,)).status is Status.UNKNOWN
    assert ServerReport("web1", check_results=(result(Status.UNKNOWN),)).status is Status.UNKNOWN


@pytest.mark.parametrize(
    "report",
    [
        ServerReport("web1", findings=(FINDING,), unknowns=(UNKNOWN,)),
        ServerReport("web1", check_results=(result(Status.VULNERABLE), result(Status.UNKNOWN))),
    ],
)
def test_anything_vulnerable_makes_the_server_vulnerable(report):
    assert report.status is Status.VULNERABLE


def test_only_a_complete_clean_scan_is_ok():
    assert ServerReport("web1", check_results=(result(Status.OK),)).status is Status.OK


NOT_COVERED = Unknown("packages from Docker", UnknownReason.NOT_COVERED, "docker-ce")


@pytest.mark.parametrize(
    "report, status",
    [
        (ServerReport("web1", not_covered=(NOT_COVERED,)), Status.OK),
        (ServerReport("web1", findings=(FINDING,), not_covered=(NOT_COVERED,)), Status.VULNERABLE),
        (ServerReport("web1", unknowns=(UNKNOWN,), not_covered=(NOT_COVERED,)), Status.UNKNOWN),
    ],
)
def test_software_nothing_can_check_does_not_change_the_status(report, status):
    """It is listed apart instead (CHK-07)."""
    assert report.status is status
