"""AGT-04, #39: administrators lower a severity until a date. Nothing is hidden and no verdict
changes."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import psycopg
import pytest

from agent.results import Finding, FixStatus, ServerReport, Severity, Status
from agent.scan import (
    ReportStore,
    ServerHistoryStore,
    SuppressionStore,
    SuppressionTarget,
    build_alert,
)
from agent.servers import Server, ServerStore
from agent.users import UserStore

LATER = datetime.now(UTC) + timedelta(days=30)
LOW, MEDIUM, HIGH, CRITICAL = Severity


@pytest.fixture
def admin(database, empty_database):
    servers = ServerStore(database)
    for name in ("db1", "web1"):
        servers.add(Server(name, f"{name}.internal", "scan", Path("/key"), "ssh-ed25519 A"))
    return UserStore(database).create_admin("admin").id


@pytest.fixture
def store(database, admin):
    return SuppressionStore(database)


def report(severity, server="web1", advisory_id="CVE-1"):
    found = Finding(
        server, advisory_id, "Debian:12", "openssl", "3.0", FixStatus.NONE, severity=severity
    )
    return ServerReport(server, (found,), collected_at=datetime.now(UTC))


def seen(store, given):
    [found] = store.with_lowered(given).findings
    return found.severity, found.lowered_from


def test_a_lowered_severity_is_shown_on_its_servers_until_it_ends(store, admin):
    made = store.lower("CVE-1", LOW, HIGH, "Not reachable", LATER, ["web1"], actor=admin)
    assert (made.severity, made.lowered_from, made.servers) == (LOW, HIGH, ("web1",))
    assert seen(store, report(HIGH)) == (LOW, HIGH)
    assert seen(store, report(HIGH, "db1")) == (HIGH, None)
    assert seen(store, report(HIGH, advisory_id="CVE-2")) == (HIGH, None)
    assert seen(store, report(None)) == (None, None)
    # Applied twice it stays the same: an administrator's scan is saved after it is shown.
    assert seen(store, store.with_lowered(report(HIGH))) == (LOW, HIGH)
    assert store.with_lowered(report(HIGH)).status is Status.VULNERABLE
    store.revoke(made.id, actor=admin)
    assert seen(store, report(HIGH)) == (HIGH, None)
    assert store.lowered() == []


def test_a_rating_that_rose_since_is_not_lowered(store, admin):
    """The decision was made about another rating."""
    store.lower("CVE-1", LOW, MEDIUM, "Not reachable", LATER, ["web1"], actor=admin)
    assert seen(store, report(MEDIUM)) == (LOW, MEDIUM)
    assert seen(store, report(CRITICAL)) == (CRITICAL, None)
    assert seen(store, report(LOW)) == (LOW, None)


def test_the_newest_decision_counts(store, admin):
    store.lower("CVE-1", LOW, HIGH, "Not reachable", LATER, ["web1"], actor=admin)
    store.lower("CVE-1", MEDIUM, HIGH, "Reachable inside", LATER, ["web1"], actor=admin)
    assert seen(store, report(HIGH)) == (MEDIUM, HIGH)


def test_lowering_hides_nothing(store, admin, database):
    store.lower("CVE-1", LOW, HIGH, "Not reachable", LATER, ["web1"], actor=admin)
    assert (store.in_force(), store.active_for("web1"), store.notes_for("web1")) == ([], [], [])
    assert store.for_server("web1") == []
    new = ReportStore(database).only_new(report(HIGH), store.for_server("web1"))
    alert = build_alert([store.with_lowered(new)])
    assert "(CVE-1, low, lowered from high), no fix yet" in alert.body
    assert "Severity: low: 1" in alert.body
    # And what is hidden is not in the list of what is lowered.
    store.suppress(SuppressionTarget.ADVISORY, "CVE-2", "Accepted", LATER, actor=admin)
    assert [each.target for each in store.lowered()] == ["CVE-1"]


def test_the_record_keeps_the_severity_of_the_data(store, admin, database):
    store.lower("CVE-1", LOW, HIGH, "Not reachable", LATER, ["web1"], actor=admin)
    reports = ReportStore(database)
    reports.save(store.with_lowered(report(HIGH)))
    assert [f.finding.severity for f in reports.open_findings("web1")] == [HIGH]
    reports.save(report(CRITICAL))
    assert [f.finding.severity for f in reports.open_findings("web1")] == [CRITICAL]
    reports.save(report(None))
    assert [f.finding.severity for f in reports.open_findings("web1")] == [None]


def test_only_an_administrator_lowers_and_only_downwards(store, admin, database):
    users = UserStore(database)
    member = users.approve(users.sign_up("kim").id, admin)
    for actor in (999, member.id):
        with pytest.raises(PermissionError):
            store.lower("CVE-1", LOW, HIGH, "Why", LATER, ["web1"], actor=actor)
    for to, since in ((HIGH, HIGH), (CRITICAL, HIGH)):
        with pytest.raises(ValueError, match="not lower"):
            store.lower("CVE-1", to, since, "Why", LATER, ["web1"], actor=admin)
    for reason, until in ((" ", LATER), ("Why", LATER + timedelta(days=90))):
        with pytest.raises(ValueError):
            store.lower("CVE-1", LOW, HIGH, reason, until, ["web1"], actor=admin)
    assert store.all() == []


def test_the_database_refuses_a_lowering_that_is_not_whole(database, admin):
    row = (
        "INSERT INTO suppressions (target_kind, target, action, reason, created_by, expires_at,"
        " severity, lowered_from) VALUES (%s, 'x', %s, 'why', %s, %s, %s, %s)"
    )
    for kind, action, severity, since in (
        ("advisory", "downgrade", "low", None),
        ("advisory", "downgrade", "nothing", "high"),
        ("advisory", "suppress", None, "high"),
        ("check", "downgrade", "low", "high"),
    ):
        with pytest.raises(psycopg.errors.CheckViolation), database.transaction() as connection:
            connection.execute(row, (kind, action, admin, LATER, severity, since))


def test_the_history_of_a_server_tells_it(store, admin, database):
    made = store.lower("CVE-1", LOW, HIGH, "Not reachable", LATER, ["web1"], actor=admin)
    store.revoke(made.id, actor=admin)
    told = ServerHistoryStore(database).of("web1").suppressions
    assert [(e.event, e.severity, e.login) for e in told] == [
        ("revoked", LOW, "admin"),
        ("made", LOW, "admin"),
    ]
