import asyncio
import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import create_autospec

import psycopg
import pytest

from agent.access import OperatingSystem, ServerState
from agent.advisories import AdvisoryMatcher, AdvisoryStore, AdvisoryUpdater, OsvClient
from agent.checks import Author, Check, CheckStore
from agent.packages import Inventory, OutsidePackage, Package
from agent.results import Status, Unknown, UnknownReason
from agent.scan import Evaluator
from agent.servers import Server, ServerStore
from agent.snapshots import Snapshot, SnapshotStore
from agent.storage import archive_partitions

NOW = datetime.now(UTC).replace(microsecond=0)
SNAPSHOT_TABLES = (
    "snapshots",
    "snapshot_packages",
    "snapshot_facts",
    "snapshot_unknowns",
    "snapshot_outside_packages",
)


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
            (
                Unknown("/home", UnknownReason.PERMISSION_DENIED, "2 folders"),
                Unknown("packages from nginx", UnknownReason.NOT_COVERED, "nginx"),
            ),
            ("6.1.0-18-amd64", "6.1.0-21-amd64"),
            # A package of another repository keeps its version, to be matched against NVD (#108).
            (OutsidePackage("dpkg", "nginx", "1.26.2-1~bookworm", "nginx"),),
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


def test_judging_a_stored_snapshot_again_gives_the_same_result(store, osv, tmp_path, fact_language):
    """A snapshot read back from the store gives the same report as before it was saved."""
    records = json.loads((Path(__file__).parents[1] / "advisories/osv_records.json").read_text())
    for record in records:
        for affected in record["affected"]:
            osv.add(affected["package"]["ecosystem"].split(":")[0], record)
    advisories = AdvisoryStore(tmp_path / "advisories.db")
    asyncio.run(AdvisoryUpdater(OsvClient(osv.transport), advisories).update(["Debian:12", "PyPI"]))
    checks = create_autospec(CheckStore, instance=True)
    checks.active_for.return_value = [
        Check("port", "sshd.port == 22", Author.ADMIN),
        Check("passwords", "sshd.password_authentication == True", Author.ADMIN),
        Check("flags", "app.flags == (True, 0, 'x')", Author.MODEL, version=2),
        Check("mode", "app.mode == 384", Author.ADMIN),
    ]
    evaluator = Evaluator(AdvisoryMatcher(advisories), checks, fact_language)
    snapshot = _snapshot(NOW)
    affected = (
        Package("Debian:12", "openssh", "1:9.2p1-2+deb12u2"),
        Package("PyPI", "requests", "2.30.0", "/srv/app/.venv"),
    )
    snapshot = replace(
        snapshot,
        inventory=replace(snapshot.inventory, packages=snapshot.inventory.packages + affected),
    )

    before = evaluator.evaluate(snapshot)
    store.save(snapshot)
    again = evaluator.evaluate(store.latest("web1"))

    assert again == before
    # The report is not empty, so the comparison says something.
    assert {f.package for f in before.findings} >= {"openssh", "requests"}
    assert [r.status for r in before.check_results] == [
        Status.VULNERABLE,
        Status.OK,
        Status.VULNERABLE,
        Status.UNKNOWN,
    ]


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
        for table in SNAPSHOT_TABLES:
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


def test_latest_months_are_those_of_registered_servers_latest_snapshots(store, old_partitions):
    """Snapshots from before a server was registered, or of a server not registered, count not."""
    earlier = {}
    for months_ago in (4, 3):
        for table in SNAPSHOT_TABLES:
            earlier[months_ago] = old_partitions(table, months_ago)

    def during(month):
        return datetime(month.year, month.month, 3, 12, tzinfo=UTC)

    store.save(_snapshot(during(earlier[4])))
    store.save(_snapshot(NOW))
    store.save(_snapshot(during(earlier[3]), server="web2"))
    store.save(_snapshot(during(earlier[4]), server="gone"))
    assert store.latest_months() == {NOW.date().replace(day=1)}


def test_latest_snapshot_not_collected_for_long_stays_out_of_the_archive(
    store, postgres, old_partitions
):
    """The months of older snapshots move, and the server can still be judged again (#120)."""
    months = {}
    for months_ago in (15, 14):
        for table in SNAPSHOT_TABLES:
            months[months_ago] = old_partitions(table, months_ago)
    with psycopg.connect(postgres.owner_url, autocommit=True) as owner:
        owner.execute("UPDATE servers SET registered_at = %s", (NOW - timedelta(days=700),))
    older, latest = (
        _snapshot(datetime(m.year, m.month, 3, 12, tzinfo=UTC)) for m in (months[15], months[14])
    )
    store.save(older)
    store.save(latest)

    moved = archive_partitions(postgres.owner_url, keep={"snapshots": store.latest_months()})

    assert moved == len(SNAPSHOT_TABLES)
    assert store.latest("web1") == latest
    with psycopg.connect(postgres.owner_url) as owner:
        archived = owner.execute(
            "SELECT tablename FROM pg_tables WHERE schemaname = 'archive' ORDER BY 1"
        ).fetchall()
    month = months[15]
    assert [name for (name,) in archived] == sorted(
        f"{table}_y{month:%Y}m{month:%m}" for table in SNAPSHOT_TABLES
    )


def test_the_servers_state_reads_back_as_saved(store):
    """CHK-06: what later tells whether the snapshot can still be trusted."""
    state = ServerState(
        NOW - timedelta(minutes=1), "cd31b777-ffa6-49f5-bffc-b3ce51cf0278", NOW - timedelta(days=2)
    )
    store.save(replace(_snapshot(NOW), state=state))
    assert store.latest("web1").state == state


def test_a_snapshot_without_its_state_reads_back_without_one(store):
    store.save(_snapshot(NOW))
    assert store.latest("web1").state is None
