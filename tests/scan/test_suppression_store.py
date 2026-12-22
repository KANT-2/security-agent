import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import psycopg
import pytest

from agent.results import SuppressedResult
from agent.scan import MAX_SUPPRESSION, SuppressionStore, SuppressionTarget
from agent.servers import Server, ServerError, ServerStore
from agent.users import UserStore

LATER = datetime.now(UTC) + timedelta(days=30)
ADVISORY = SuppressionTarget.ADVISORY


def _server(name):
    return Server(name, f"{name}.internal", "scan", Path("/keys/scan"), "ssh-ed25519 AAAA")


@pytest.fixture
def servers(database, empty_database):
    store = ServerStore(database)
    for name in ("db1", "web1"):
        store.add(_server(name))
    return store


@pytest.fixture
def admin(database, servers):
    return UserStore(database).create_admin("admin").id


@pytest.fixture
def store(database, servers):
    return SuppressionStore(database)


def _targets(store, server, at=None):
    return [s.target for s in store.active_for(server, at)]


def test_every_server_means_the_servers_registered_now(store, servers, admin):
    """A server registered after the suppression is not suppressed (SRV-04)."""
    made = store.suppress(ADVISORY, "CVE-2024-6387", "Patched by hand", LATER, actor=admin)
    servers.add(_server("app1"))
    assert made.servers == ("db1", "web1")
    assert _targets(store, "web1") == ["CVE-2024-6387"]
    assert _targets(store, "app1") == []


def test_expired_suppression_is_not_in_force(store, admin):
    made = store.suppress(ADVISORY, "CVE-1", "Accepted risk", LATER, ["web1"], actor=admin)
    assert _targets(store, "web1", LATER - timedelta(seconds=1)) == ["CVE-1"]
    assert _targets(store, "web1", LATER) == []
    assert _targets(store, "db1") == []
    # Kept with who made it and why after it ends (AGT-04).
    assert store.all() == [made]
    assert (made.reason, made.created_by, made.expires_at) == ("Accepted risk", admin, LATER)


def test_revoked_suppression_is_kept(store, admin):
    made = store.suppress(
        SuppressionTarget.CHECK, "ports", "Firewall", LATER, ["web1"], actor=admin
    )
    store.revoke(made.id, actor=admin)
    assert _targets(store, "web1") == []
    [revoked] = store.all()
    assert (revoked.revoked_by, revoked.revoked_at is not None) == (admin, True)
    with pytest.raises(LookupError):
        store.revoke(made.id, actor=admin)


def test_those_in_force_are_told_with_the_servers_they_still_cover(store, servers, admin):
    """AGT-04: what is hidden is always seen, and nothing is said to be hidden that is not."""
    both = store.suppress(ADVISORY, "CVE-1", "Accepted risk", LATER, actor=admin)
    gone = store.suppress(ADVISORY, "CVE-2", "Accepted risk", LATER, ["web1"], actor=admin)
    ended = store.suppress(ADVISORY, "CVE-3", "Accepted risk", LATER, ["db1"], actor=admin)
    store.revoke(ended.id, actor=admin)
    soon = datetime.now(UTC) + timedelta(seconds=3)
    over = store.suppress(ADVISORY, "CVE-4", "Accepted risk", soon, ["db1"], actor=admin)
    assert [s.id for s in store.in_force()] == [over.id, gone.id, both.id]
    time.sleep(max(0, (soon - datetime.now(UTC)).total_seconds()) + 0.05)
    assert store.in_force() == [gone, both]
    with pytest.raises(LookupError):
        store.revoke(over.id, actor=admin)
    servers.remove("web1")
    servers.add(_server("web1"))
    assert [(s.id, s.servers) for s in store.in_force()] == [(both.id, ("db1",))]


def test_suppressions_of_a_server_include_ended_ones(store, servers, admin):
    """The alert needs to know which ended, to report their results again (AGT-04)."""
    ended = store.suppress(ADVISORY, "CVE-1", "Accepted risk", LATER, ["web1"], actor=admin)
    store.revoke(ended.id, actor=admin)
    store.suppress(ADVISORY, "CVE-2", "Accepted risk", LATER, ["db1"], actor=admin)
    [revoked] = store.for_server("web1")
    assert (revoked.target, revoked.revoked_by) == ("CVE-1", admin)
    assert not revoked.in_force(datetime.now(UTC))
    assert revoked.ends_at == revoked.revoked_at
    servers.remove("web1")
    servers.add(_server("web1"))
    assert store.for_server("web1") == []


def test_a_report_is_told_what_is_suppressed_on_its_server_now(store, servers, admin):
    """AGT-04: until when, why and by whom. Of two for one result, the one that ends last."""
    sooner = LATER - timedelta(days=1)
    store.suppress(ADVISORY, "CVE-1", "Accepted risk", LATER, ["web1"], actor=admin)
    store.suppress(ADVISORY, "CVE-1", "Until Friday", sooner, ["web1"], actor=admin)
    store.suppress(SuppressionTarget.CHECK, "ports", "Firewall", LATER, actor=admin)
    ended = store.suppress(ADVISORY, "CVE-2", "Accepted risk", LATER, ["web1"], actor=admin)
    store.revoke(ended.id, actor=admin)
    ports = SuppressedResult("check", "ports", LATER, "Firewall", "admin")
    assert store.notes_for("web1") == [
        SuppressedResult("advisory", "CVE-1", LATER, "Accepted risk", "admin"),
        ports,
    ]
    assert store.notes_for("db1") == [ports]
    servers.remove("web1")
    servers.add(_server("web1"))
    assert store.notes_for("web1") == []


def test_server_registered_again_is_another_server(store, servers, admin):
    store.suppress(ADVISORY, "CVE-1", "Accepted risk", LATER, ["web1"], actor=admin)
    servers.remove("web1")
    servers.add(_server("web1"))
    assert _targets(store, "web1") == []


def test_only_administrators_suppress(database, store, admin):
    user = UserStore(database).sign_up("alice").id
    UserStore(database).approve(user, admin)
    with pytest.raises(PermissionError):
        store.suppress(ADVISORY, "CVE-1", "Accepted risk", LATER, actor=user)
    made = store.suppress(ADVISORY, "CVE-1", "Accepted risk", LATER, actor=admin)
    with pytest.raises(PermissionError):
        store.revoke(made.id, actor=user)


@pytest.mark.parametrize(
    ("target", "reason", "expires_at", "chosen", "error"),
    [
        ("CVE-1", " ", LATER, None, ValueError),
        ("", "why", LATER, None, ValueError),
        ("CVE-1", "why", datetime.now(UTC) - timedelta(days=1), None, ValueError),
        ("CVE-1", "why", LATER + MAX_SUPPRESSION, None, ValueError),
        ("CVE-1", "why", LATER, [], ValueError),
        ("CVE-1", "why", LATER, ["nope"], ServerError),
    ],
)
def test_suppression_needs_a_reason_expiry_and_servers(
    store, admin, target, reason, expires_at, chosen, error
):
    with pytest.raises(error):
        store.suppress(ADVISORY, target, reason, expires_at, chosen, actor=admin)
    assert store.all() == []


@pytest.mark.parametrize(
    "statement",
    [
        "DELETE FROM suppressions",
        "DELETE FROM suppression_servers",
        "UPDATE suppressions SET expires_at = expires_at + interval '1 year'",
        "UPDATE suppressions SET reason = 'changed'",
        "UPDATE suppression_servers SET server = 'app1'",
        "UPDATE suppression_revocations SET revoked_at = NULL",
        "DELETE FROM suppression_revocations",
    ],
)
def test_app_cannot_rewrite_suppressions(database, store, admin, statement):
    store.suppress(ADVISORY, "CVE-1", "Accepted risk", LATER, actor=admin)
    with pytest.raises(psycopg.errors.InsufficientPrivilege), database.transaction() as c:
        c.execute(statement)
