from dataclasses import replace
from datetime import UTC, datetime

import psycopg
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
from agent.scan import ReportStore

AT = datetime(2026, 12, 15, 3, 0, tzinfo=UTC)
OPENSSH = Finding(
    "web1",
    "CVE-2024-6387",
    "Debian:12",
    "openssh-server",
    "1:9.2p1-2",
    FixStatus.AVAILABLE,
    "1:9.2p1-2+deb12u3",
)
DJANGO = Finding(
    "web1", "GHSA-1", "PyPI", "django", "4.2.1", FixStatus.AVAILABLE, "4.2.2", "/srv/app"
)
PORTS = CheckResult("web1", "ports", Status.VULNERABLE, "telnet is open", version=2)
UNREACHABLE = Unknown("web1", UnknownReason.HOST_KEY_MISMATCH)


@pytest.fixture
def store(database, empty_database):
    return ReportStore(database)


def _report(*results, unknowns=()):
    findings = tuple(r for r in results if isinstance(r, Finding))
    checks = tuple(r for r in results if isinstance(r, CheckResult))
    return ServerReport("web1", findings, checks, tuple(unknowns), AT)


def _open(database, table):
    column = "advisory_id" if table == "findings" else "\"check\" || ':' || status"
    with database.transaction() as connection:
        rows = connection.execute(
            f"SELECT {column}, resolved_at IS NOT NULL FROM {table} ORDER BY id"
        ).fetchall()
    return rows


def test_known_results_are_not_new_again(database, store):
    """The same report has nothing new the second time."""
    report = _report(OPENSSH, DJANGO, PORTS)
    assert store.only_new(report) == report
    store.save(report)
    assert store.only_new(report) == _report()
    # A new package version of the same finding is not a new finding.
    store.save(_report(replace(OPENSSH, version="1:9.2p1-2+b1"), DJANGO, PORTS))
    assert store.only_new(report) == _report()
    assert ReportStore(database).only_new(_report(OPENSSH)) == _report()


def test_resolved_results_are_forgotten(database, store):
    """A vulnerability that is gone counts as new if it returns, and when it was resolved stays."""
    store.save(_report(OPENSSH, DJANGO, PORTS))
    store.save(_report(DJANGO))
    assert _open(database, "findings") == [("CVE-2024-6387", True), ("GHSA-1", False)]
    assert _open(database, "check_results") == [("ports:vulnerable", True)]
    assert store.only_new(_report(OPENSSH, DJANGO, PORTS)) == _report(OPENSSH, PORTS)
    store.save(_report(OPENSSH, DJANGO, PORTS))
    assert [row for row in _open(database, "findings") if not row[1]] == [
        ("GHSA-1", False),
        ("CVE-2024-6387", False),
    ]


def test_results_that_could_not_be_checked_are_kept(database, store):
    """A failed scan does not count as resolved."""
    store.save(_report(OPENSSH, PORTS))
    store.save(_report(unknowns=[UNREACHABLE]))
    assert _open(database, "findings") == [("CVE-2024-6387", False)]
    assert _open(database, "check_results") == [("ports:vulnerable", False)]
    # The unknown is reported every time: the administrator learns of it (OPS-01).
    assert store.only_new(_report(unknowns=[UNREACHABLE])).unknowns == (UNREACHABLE,)


def test_check_that_could_not_run_keeps_its_verdict(database, store):
    """An unknown verdict is recorded beside the last known one, which stays open (CHK-04)."""
    failed = CheckResult(
        "web1",
        "ports",
        Status.UNKNOWN,
        unknown=Unknown("ports", UnknownReason.CHECK_FAILED),
        version=2,
    )
    store.save(_report(PORTS))
    store.save(_report(failed))
    assert _open(database, "check_results") == [
        ("ports:vulnerable", False),
        ("ports:unknown", False),
    ]
    assert store.only_new(_report(failed)) == _report()
    assert store.only_new(_report(PORTS)) == _report()


def test_changed_verdict_is_new_and_ends_the_old_one(database, store):
    fixed = CheckResult("web1", "ports", Status.OK, version=2)
    rewritten = CheckResult("web1", "ports", Status.VULNERABLE, "telnet is open", version=3)
    store.save(_report(PORTS))
    assert store.only_new(_report(fixed)) == _report(fixed)
    store.save(_report(fixed))
    assert store.only_new(_report(rewritten)) == _report(rewritten)
    store.save(_report(rewritten))
    assert _open(database, "check_results") == [
        ("ports:vulnerable", True),
        ("ports:ok", True),
        ("ports:vulnerable", False),
    ]


@pytest.mark.parametrize(
    "statement",
    [
        "DELETE FROM findings",
        "DELETE FROM check_results",
        "UPDATE findings SET server = 'db1'",
        "UPDATE findings SET first_seen = now()",
        "UPDATE check_results SET \"check\" = 'other'",
        "UPDATE check_results SET status = 'ok'",
    ],
)
def test_app_cannot_delete_or_rewrite_results(database, store, statement):
    store.save(_report(OPENSSH, PORTS))
    with pytest.raises(psycopg.errors.InsufficientPrivilege), database.transaction() as c:
        c.execute(statement)


@pytest.mark.parametrize("table", ["findings", "check_results"])
def test_resolved_results_are_final(database, store, table):
    """A resolved result cannot be reopened or changed: if it returns it is a new row."""
    store.save(_report(OPENSSH, PORTS))
    store.save(_report())
    with (
        pytest.raises(psycopg.errors.IntegrityConstraintViolation),
        database.transaction() as c,
    ):
        c.execute(f"UPDATE {table} SET resolved_at = NULL")
