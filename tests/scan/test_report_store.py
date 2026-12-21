from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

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
from agent.scan import ReportStore, Suppression, SuppressionTarget
from agent.servers import Server, ServerStore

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


def _suppression(target_kind, target, *, ends_at, revoked=False):
    made = datetime.now(UTC) - timedelta(days=7)
    if revoked:
        expires = made + timedelta(days=30)
        return Suppression(1, target_kind, target, "why", ("web1",), 1, made, expires, 1, ends_at)
    return Suppression(1, target_kind, target, "why", ("web1",), 1, made, ends_at)


def test_suppressed_results_are_kept_but_not_reported(database, store):
    """A suppression keeps results out of the alert, never out of the record (AGT-04)."""
    later = datetime.now(UTC) + timedelta(days=30)
    suppressions = [
        _suppression(SuppressionTarget.ADVISORY, OPENSSH.advisory_id, ends_at=later),
        _suppression(SuppressionTarget.CHECK, "ports", ends_at=later),
        _suppression(SuppressionTarget.CHECK, "users", ends_at=later),
    ]
    failed = CheckResult(
        "web1", "users", Status.UNKNOWN, unknown=Unknown("users", UnknownReason.CHECK_FAILED)
    )
    report = _report(OPENSSH, DJANGO, PORTS, failed)
    # Only vulnerable verdicts are hidden: a check that could not run stays visible (CHK-04).
    assert store.only_new(report, suppressions) == _report(DJANGO, failed)
    store.save(report)
    store.save(report)
    # Still open while the package is still there: suppressing is not fixing.
    assert _open(database, "findings") == [
        (OPENSSH.advisory_id, False),
        (DJANGO.advisory_id, False),
    ]
    assert _open(database, "check_results")[0] == ("ports:vulnerable", False)


@pytest.mark.parametrize("revoked", [False, True])
def test_result_is_reported_once_when_its_suppression_ends(store, revoked):
    """An expired or revoked suppression brings its results back once, then they are known."""
    report = _report(OPENSSH, PORTS)
    store.save(report)
    # Ended after the results were last seen, and before now.
    ended = datetime.now(UTC)
    suppressions = [
        _suppression(
            SuppressionTarget.ADVISORY, OPENSSH.advisory_id, ends_at=ended, revoked=revoked
        ),
        _suppression(SuppressionTarget.CHECK, "ports", ends_at=ended, revoked=revoked),
    ]
    assert store.only_new(report, suppressions) == report
    store.save(report)
    assert store.only_new(report, suppressions) == _report()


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


def test_an_unknown_is_told_once_while_it_stays(store):
    """VUL-06 (2026-12-19): an unreachable server is not reported at every scan."""
    assert store.only_new(_report(unknowns=[UNREACHABLE])).unknowns == (UNREACHABLE,)
    store.save(_report(unknowns=[UNREACHABLE]))
    # The same subject and reason, with another detail, is the same unknown.
    again = replace(UNREACHABLE, detail="another key again")
    assert store.only_new(_report(unknowns=[again])).unknowns == ()
    store.save(_report(unknowns=[again]))
    # Another reason is new.
    refused = Unknown("web1", UnknownReason.CONNECTION_FAILED, "refused")
    assert store.only_new(_report(unknowns=[refused])).unknowns == (refused,)


def test_an_unknown_that_went_away_is_told_again_when_it_comes_back(database, store):
    store.save(_report(unknowns=[UNREACHABLE]))
    store.save(_report())
    assert store.only_new(_report(unknowns=[UNREACHABLE])).unknowns == (UNREACHABLE,)
    # Nothing is deleted: the first one is resolved, and its row stays.
    store.save(_report(unknowns=[UNREACHABLE]))
    with database.transaction() as connection:
        rows = connection.execute(
            "SELECT resolved_at IS NULL FROM unknown_results ORDER BY id"
        ).fetchall()
    assert rows == [(False,), (True,)]


def test_unknowns_are_kept_per_server(store):
    store.save(_report(unknowns=[UNREACHABLE]))
    other = ServerReport("db1", unknowns=(Unknown("db1", UnknownReason.HOST_KEY_MISMATCH),))
    assert store.only_new(other).unknowns == other.unknowns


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
        "DELETE FROM judged_servers",
        "UPDATE judged_servers SET server = 'db1'",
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


def test_servers_without_a_finding_are_clean_only_once_judged_in_full(database, store):
    """CHK-04: a server never judged, or not in full, is told apart from a clean one."""
    servers = ServerStore(database)
    for name in ("db1", "mail1", "web1"):
        servers.add(Server(name, "10.0.0.5", "scan", Path("/keys/scan"), "ssh-ed25519 AAAA"))
    # Nothing was found on web1.
    store.save(_report())
    store.save(replace(_report(unknowns=(UNREACHABLE,)), server="mail1"))
    store.save(replace(_report(), server="not-registered"))
    never, partly = store.not_settled()
    assert (never.subject, never.reason) == ("db1", UnknownReason.NOT_COLLECTED)
    assert (partly.subject, partly.reason) == ("mail1", UnknownReason.INCOMPLETE)
    store.save(replace(_report(), server="mail1"))
    store.save(replace(_report(), server="db1"))
    assert store.not_settled() == []
    # Another server under the same name was not judged yet.
    servers.remove("web1")
    servers.add(Server("web1", "10.0.0.9", "scan", Path("/keys/scan"), "ssh-ed25519 BBBB"))
    assert [server.subject for server in store.not_settled()] == ["web1"]
    store.save(_report())
    assert store.not_settled() == []


def test_vulnerable_checks_of_registered_servers(database, store):
    """Only the latest verdict, and only since the server was registered (AGT-04)."""
    servers = ServerStore(database)
    servers.add(Server("web1", "10.0.0.5", "scan", Path("/keys/scan"), "ssh-ed25519 AAAA"))
    users = CheckResult("web1", "users", Status.OK, version=1)
    store.save(_report(PORTS, users))
    assert store.vulnerable_checks() == [PORTS]
    store.save(_report(replace(PORTS, status=Status.OK), replace(users, status=Status.VULNERABLE)))
    assert [r.check for r in store.vulnerable_checks()] == ["users"]
    servers.remove("web1")
    assert store.vulnerable_checks() == []
    servers.add(Server("web1", "10.0.0.9", "scan", Path("/keys/scan"), "ssh-ed25519 BBBB"))
    assert store.vulnerable_checks() == []


def test_open_findings_of_registered_servers(database, store):
    """Since each server was registered, so a name registered again starts empty (#59)."""
    servers = ServerStore(database)
    servers.add(Server("web1", "10.0.0.5", "scan", Path("/keys/scan"), "ssh-ed25519 AAAA"))
    store.save(_report(OPENSSH, DJANGO, PORTS))
    store.save(
        replace(_report(OPENSSH), server="web2", findings=(replace(OPENSSH, server="web2"),))
    )
    assert [f.finding for f in store.open_findings()] == [OPENSSH, DJANGO]
    assert store.open_findings("web2") == []
    store.save(_report(OPENSSH))
    assert [(f.finding, f.collected_at) for f in store.open_findings("web1")] == [(OPENSSH, AT)]
    servers.remove("web1")
    servers.add(Server("web1", "10.0.0.9", "scan", Path("/keys/scan"), "ssh-ed25519 BBBB"))
    assert store.open_findings() == []
    # Found again on the new server: the open row is updated, not added, and it counts.
    store.save(_report(OPENSSH))
    assert [f.finding for f in store.open_findings()] == [OPENSSH]
