from datetime import UTC, datetime, timedelta
from pathlib import Path

import psycopg
import pytest

from agent.access import OperatingSystem
from agent.packages import Inventory, Package
from agent.results import Unknown, UnknownReason
from agent.servers import Server, ServerStore
from agent.snapshots import Snapshot, SnapshotStore

NOW = datetime.now(UTC).replace(microsecond=0)


def _snapshot(at: datetime, server: str = "web1") -> Snapshot:
    return Snapshot(
        server,
        at,
        OperatingSystem("debian", "12", "Debian GNU/Linux 12", "6.1.0-18-amd64"),
        Inventory(
            (
                Package("Debian:12", "openssl", "3.0.11-1~deb12u2"),
                Package("PyPI", "django", "4.2.1", "/srv/app/.venv"),
                Package("Debian:12", "bash", "5.2.15-2+b2"),
            ),
            (Unknown("/home", UnknownReason.PERMISSION_DENIED, "2 folders"),),
            ("6.1.0-18-amd64", "6.1.0-21-amd64"),
        ),
        {
            "sshd.password_authentication": False,
            "sshd.port": 22,
            "nginx.version": "1.22.1",
            "nginx.protocols": ("TLSv1.2", "TLSv1.3"),
            "app.flags": (True, 0, "x"),
        },
        {"app.mode": Unknown("/srv/app/config", UnknownReason.ROOT_REQUIRED)},
    )


@pytest.fixture
def servers(database, empty_database, postgres):
    """web1 and web2, registered a day before the snapshots of these tests."""
    servers = ServerStore(database)
    for n, name in enumerate(("web1", "web2"), start=5):
        servers.add(Server(name, f"10.0.0.{n}", "scan", Path("/keys/scan"), "ssh-ed25519 AAAA"))
    with psycopg.connect(postgres.owner_url, autocommit=True) as owner:
        owner.execute("UPDATE servers SET registered_at = %s", (NOW - timedelta(days=1),))
    return servers


@pytest.fixture
def store(database, servers):
    return SnapshotStore(database)


def test_latest_snapshot_is_the_newest(database, store):
    """After reopening the store, latest returns the last snapshot saved for the server."""
    older, newer = _snapshot(NOW - timedelta(hours=1)), _snapshot(NOW)
    store.save(newer)
    store.save(older)
    store.save(_snapshot(NOW + timedelta(minutes=1), server="web2"))
    assert SnapshotStore(database).latest("web1") == newer
    with database.transaction() as connection:
        count = connection.execute("SELECT count(*) FROM snapshots WHERE server = 'web1'")
        assert count.fetchone() == (2,)


def test_server_never_collected_has_no_snapshot(store):
    """latest returns None."""
    assert store.latest("web1") is None


def test_unregistered_server_has_no_snapshot(store, servers):
    """Its snapshots stay, but nothing is judged on them."""
    store.save(_snapshot(NOW))
    servers.remove("web1")
    assert store.latest("web1") is None


def test_server_registered_again_starts_without_snapshots(store, servers):
    """Another server under the same name is not judged on its predecessor's snapshot (#81)."""
    store.save(_snapshot(NOW))
    servers.remove("web1")
    servers.add(Server("web1", "10.0.0.9", "scan", Path("/keys/scan"), "ssh-ed25519 BBBB"))
    assert store.latest("web1") is None
    collected = datetime.now(UTC) + timedelta(seconds=1)
    store.save(_snapshot(collected))
    assert store.latest("web1") == _snapshot(collected)


@pytest.mark.skip(reason="CHK-06: to do")
def test_judging_a_stored_snapshot_again_gives_the_same_result():
    """A snapshot read back from the store gives the same report as before it was saved."""
    raise NotImplementedError


def test_snapshot_reads_back_as_saved(store):
    """Every value comes back equal and of the same type, so judging it again can agree."""
    saved = _snapshot(NOW)
    store.save(saved)
    read = store.latest("web1")
    assert read == saved
    assert {name: type(value) for name, value in read.facts.items()} == {
        name: type(value) for name, value in saved.facts.items()
    }
    assert [type(v) for v in read.facts["app.flags"]] == [bool, int, str]


def test_snapshot_without_system_or_anything_found(store):
    empty = Snapshot("web1", NOW)
    store.save(empty)
    assert store.latest("web1") == empty


def test_snapshots_go_to_the_partition_of_their_month(database, store):
    this_month = NOW.replace(day=1, hour=12)
    last_month = (this_month - timedelta(days=1)).replace(day=1)
    for at in (last_month, this_month):
        store.save(_snapshot(at))
    with database.transaction() as connection:
        for table in ("snapshots", "snapshot_packages", "snapshot_facts", "snapshot_unknowns"):
            months = connection.execute(
                f"SELECT DISTINCT tableoid::regclass::text FROM {table}"
            ).fetchall()
            assert sorted(m for (m,) in months) == [
                f"{table}_y{at:%Y}m{at:%m}" for at in (last_month, this_month)
            ]


@pytest.mark.parametrize(
    "statement", ["DELETE FROM snapshots", "UPDATE snapshot_facts SET value = 'true'"]
)
def test_snapshots_cannot_be_changed_by_the_agent(database, store, statement):
    store.save(_snapshot(NOW))
    with pytest.raises(psycopg.errors.InsufficientPrivilege), database.transaction() as connection:
        connection.execute(statement)
