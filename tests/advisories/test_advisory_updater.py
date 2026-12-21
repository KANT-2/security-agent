import asyncio
import sqlite3
from datetime import UTC, datetime
from unittest.mock import create_autospec

import pytest

from agent.advisories import (
    Advisory,
    AdvisoryError,
    AdvisoryStore,
    AdvisoryUpdater,
    OsvClient,
    advisory_store,
)

PACKAGES = ["openssh", "openssl", "bash", "zlib"]


@pytest.fixture
def debian(osv):
    """A hundred Debian records, enough that a few changes do not mean downloading everything."""
    for number in range(100):
        package = PACKAGES[number % len(PACKAGES)]
        osv.add("Debian", osv.record(f"DEBIAN-CVE-2026-{number}", "Debian:12", package, "1:2"))
    return osv


def updater(osv, tmp_path, name="advisories.db"):
    return AdvisoryUpdater(OsvClient(osv.transport), AdvisoryStore(tmp_path / name))


def everything(store, release="Debian:12"):
    return {package: store.find(release, package) for package in PACKAGES}


def change(osv):
    """A fix, a withdrawal, a new record and a record that moves to another release."""
    osv.change("Debian", osv.record("DEBIAN-CVE-2026-0", "Debian:12", "openssh", "1:3"))
    withdrawn = {"withdrawn": "2026-12-16T00:00:00Z"}
    osv.change("Debian", osv.record("DEBIAN-CVE-2026-1", "Debian:12", "openssl", **withdrawn))
    osv.change("Debian", osv.record("DEBIAN-CVE-2026-100", "Debian:12", "zlib", "1:5"))
    osv.change("Debian", osv.record("DEBIAN-CVE-2026-2", "Debian:11", "bash", "1:2"))


def test_changes_give_the_same_result_as_a_full_download(debian, tmp_path):
    """Compare both stores at the same point in time."""
    changes = updater(debian, tmp_path)
    asyncio.run(changes.update(["Debian:12"]))
    change(debian)
    debian.requests.clear()
    asyncio.run(changes.update(["Debian:12"]))

    assert "/Debian/all.zip" not in debian.paths()
    full = updater(debian, tmp_path, "full.db")
    asyncio.run(full.update(["Debian:12"]))
    assert everything(changes.store) == everything(full.store)
    assert len(everything(full.store)["openssh"]) == 25


def test_withdrawn_records_disappear(debian, tmp_path):
    """A record withdrawn in a change is no longer found."""
    update = updater(debian, tmp_path)
    asyncio.run(update.update(["Debian:12"]))
    change(debian)
    asyncio.run(update.update(["Debian:12"]))
    assert "DEBIAN-CVE-2026-1" not in [a.id for a in update.store.find("Debian:12", "openssl")]


def test_interrupted_download_keeps_the_earlier_data(debian, tmp_path):
    """The update raises AdvisoryError and the store is unchanged."""
    update = updater(debian, tmp_path)
    asyncio.run(update.update(["Debian:12"]))
    before = (everything(update.store), update.store.updated_at("Debian:12"))
    change(debian)
    debian.failing.add("Debian/DEBIAN-CVE-2026-100.json")
    with pytest.raises(AdvisoryError):
        asyncio.run(update.update(["Debian:12"]))
    assert (everything(update.store), update.store.updated_at("Debian:12")) == before


def test_many_changes_download_everything_again(debian, tmp_path):
    """At ten percent of the records (VUL-01)."""
    update = updater(debian, tmp_path)
    asyncio.run(update.update(["Debian:12"]))
    for number in range(10):
        debian.change("Debian", debian.record(f"DEBIAN-CVE-2026-{number}", "Debian:12", "bash"))
    debian.requests.clear()
    asyncio.run(update.update(["Debian:12"]))
    assert "/Debian/all.zip" in debian.paths()
    assert not [path for path in debian.paths() if path.endswith(".json")]


def test_releases_of_one_ecosystem_share_one_download(debian, tmp_path):
    debian.add("Debian", debian.record("DSA-1", "Debian:11", "openssh", "1:2"))
    update = updater(debian, tmp_path)
    asyncio.run(update.update(["Debian:11", "Debian:12", "Debian:9"]))
    assert debian.paths() == ["/Debian/all.zip"]
    assert [a.id for a in update.store.find("Debian:11", "openssh")] == ["DSA-1"]
    assert update.store.count("Debian:12") == 100
    # Downloaded, and OSV has nothing for it.
    assert update.store.updated_at("Debian:9") and update.store.count("Debian:9") == 0


def test_nothing_changed_downloads_only_the_change_list(debian, tmp_path):
    update = updater(debian, tmp_path)
    asyncio.run(update.update(["Debian:12"]))
    first = update.store.updated_at("Debian:12")
    debian.requests.clear()
    asyncio.run(update.update(["Debian:12"]))
    assert debian.paths() == ["/Debian/modified_id.csv"]
    assert update.store.updated_at("Debian:12") > first


def test_failing_ecosystem_does_not_stop_the_others(debian, tmp_path):
    debian.add("Alpine", debian.record("ALPINE-CVE-1", "Alpine:v3.20", "musl", "1.2.5-r1"))
    debian.failing.add("Debian/all.zip")
    update = updater(debian, tmp_path)
    with pytest.raises(AdvisoryError, match="Debian"):
        asyncio.run(update.update(["Debian:12", "Alpine:v3.20"]))
    assert update.store.count("Alpine:v3.20") == 1
    assert update.store.updated_at("Debian:12") is None


def test_the_publication_date_is_kept_and_read_back(osv, tmp_path):
    osv.add(
        "Debian",
        osv.record("DSA-1", "Debian:12", "openssh", "1:2", published="2026-12-01T09:30:00Z"),
    )
    osv.add("Debian", osv.record("DSA-2", "Debian:12", "openssh", "1:3"))
    update = updater(osv, tmp_path)
    asyncio.run(update.update(["Debian:12"]))
    found = {a.id: a.published for a in update.store.find("Debian:12", "openssh")}
    assert found == {"DSA-1": datetime(2026, 12, 1, 9, 30, tzinfo=UTC), "DSA-2": None}


def test_data_kept_before_publication_dates_is_downloaded_in_full_once(debian, tmp_path):
    """Changes alone would leave the records that did not change without their date (AGT-05)."""
    path = tmp_path / "advisories.db"
    update = updater(debian, tmp_path)
    asyncio.run(update.update(["Debian:12"]))
    # As a store made before the format column was added: its releases have no format.
    with sqlite3.connect(path) as connection:
        connection.execute("ALTER TABLE releases DROP COLUMN format")
    debian.requests.clear()
    older = updater(debian, tmp_path)
    assert older.store.updated_at("Debian:12") is not None, "the matcher still sees the data"
    assert older.store.changes_since("Debian:12") is None
    asyncio.run(older.update(["Debian:12"]))
    assert "/Debian/all.zip" in debian.paths()
    debian.requests.clear()
    change(debian)
    asyncio.run(older.update(["Debian:12"]))
    assert "/Debian/all.zip" not in debian.paths(), "after that, changes are enough"
    assert older.store.changes_since("Debian:12") is not None


def test_updates_in_one_process_wait_for_each_other(tmp_path, monkeypatch):
    """OPS-01, AGT-05: the scheduled scan and the classification may start together. The second
    would block the event loop on the store's lock, which the first holds while it downloads."""
    monkeypatch.setattr(advisory_store, "LOCK_TIMEOUT_SECONDS", 0.1)

    async def slowly(ecosystem):
        for release in ("Debian:11", "Debian:12"):
            yield Advisory(f"CVE-{release}", release, "openssh")
            await asyncio.sleep(0.05)

    client = create_autospec(OsvClient, instance=True)
    client.fetch_all.side_effect = slowly
    store = AdvisoryStore(tmp_path / "advisories.db")
    updating = AdvisoryUpdater(client, store)

    async def both():
        await asyncio.gather(updating.update(["Debian:12"]), updating.update(["Debian:11"]))

    asyncio.run(both())
    for release in ("Debian:11", "Debian:12"):
        assert [each.id for each in store.find(release, "openssh")] == [f"CVE-{release}"]
