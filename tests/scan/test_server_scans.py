"""#209: an administrator scans one server from the page, without a model."""

import asyncio
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import AsyncMock, create_autospec

import psycopg
import pytest

from agent.notify import NotificationLog
from agent.results import (
    CheckResult,
    ServerReport,
    Status,
    Unknown,
    UnknownReason,
)
from agent.scan import (
    ChatDelivery,
    ReportStore,
    Scanner,
    ScanStage,
    ScanTimer,
    ScheduledScan,
    ServerScanLog,
    ServerScans,
    SuppressionStore,
    scheduled_scan,
)
from agent.scan.server_scans import MOST_SCANS
from agent.servers import Server, ServerError, ServerStore
from agent.snapshots import Snapshot
from agent.storage import Database
from agent.users import UserStore

AT = datetime(2026, 12, 22, 3, 0, tzinfo=UTC)


@pytest.fixture
def database(postgres):
    """With room for several scans, each of which holds a connection for its lock."""
    with Database(postgres.app_url, max_size=6) as database:
        yield database


@pytest.fixture
def send_all(monkeypatch):
    sender = AsyncMock(return_value=[])
    monkeypatch.setattr(scheduled_scan, "send_all", sender)
    return sender


@pytest.fixture
def servers(database, empty_database):
    store = ServerStore(database)
    for number, name in enumerate(["db1", "web1", "web2", "web3"], 1):
        address = f"192.0.2.{number}"
        store.add(Server(name, address, "scan", Path("/keys/scan"), "ssh-ed25519 AAAA"), actor=None)
    return store


@pytest.fixture
def admin(database, empty_database):
    return UserStore(database).create_admin("admin").id


@pytest.fixture
def scans(database, servers, send_all):
    scanner = create_autospec(Scanner, instance=True)
    scanner.collect_now.side_effect = lambda name: Snapshot(name, AT)
    scanner.judge.side_effect = lambda snapshot: _vulnerable(snapshot.server)
    chat = create_autospec(ChatDelivery, instance=True)
    scan = ScheduledScan(
        servers,
        scanner,
        ReportStore(database),
        NotificationLog(database),
        SuppressionStore(database),
        chat,
    )
    return ServerScans(database, scan, ServerScanLog(database))


def _vulnerable(server):
    result = CheckResult(server, "telnet_open", Status.VULNERABLE, "", None, 1)
    return ServerReport(server, check_results=(result,), collected_at=AT)


async def _finish(scans):
    await asyncio.gather(*scans._tasks.values(), return_exceptions=True)
    await asyncio.sleep(0)


def _scan(scans, server="web1", channels=(), actor=None):
    async def run():
        await scans.start(server, channels, actor=actor)
        await _finish(scans)

    asyncio.run(run())
    return scans.latest(server)


def test_what_is_new_is_told_to_the_chat_and_channels_once_and_saved(scans, send_all, admin):
    first = _scan(scans, channels=["slack"], actor=admin)
    assert (first.started_by, first.verdict, first.failure) == ("admin", "vulnerable", "")
    assert first.ended_at >= first.started_at
    assert scans.report(first) == _vulnerable("web1")
    [told] = scans.scan.chat.deliver.await_args.args
    assert [report.server for report in told] == ["web1"]
    assert send_all.await_args.args[0] == ["slack"]

    # Saved: neither a second scan nor the schedule tells it again (VUL-06).
    second = _scan(scans, channels=["slack"], actor=admin)
    assert second.scan != first.scan and second.verdict == "vulnerable"
    assert scans.report(first) is None
    scans.scan.scanner.refresh.return_value = [_vulnerable("web1")]
    asyncio.run(scans.scan.run(["slack"]))
    assert scans.scan.chat.deliver.await_count == send_all.await_count == 1


def test_the_server_is_always_collected_again(scans):
    _scan(scans)
    scans.scan.scanner.collect_now.assert_awaited_once_with("web1")
    scans.scan.scanner.refresh.assert_not_called()


def test_an_unreachable_server_ends_as_unknown_not_ok(scans):
    unknown = Unknown("server", UnknownReason.CONNECTION_FAILED)
    scans.scan.scanner.judge.side_effect = [ServerReport("web1", unknowns=(unknown,))]
    ended = _scan(scans)
    assert (ended.verdict, ended.failure) == ("unknown", "")


def test_a_failed_scan_keeps_only_the_errors_type(scans, postgres, caplog):
    scans.scan.scanner.collect_now.side_effect = RuntimeError("password at 192.0.2.1")
    failed = _scan(scans, channels=["slack"])
    assert (failed.failure, failed.verdict) == ("RuntimeError", "")
    assert scans.report(failed) is None
    scans.scan.chat.failed.assert_not_awaited()
    assert "192.0.2.1" not in caplog.text
    with psycopg.connect(postgres.owner_url) as owner:
        rows = owner.execute("SELECT to_jsonb(e)::text FROM server_scan_events e").fetchall()
    assert len(rows) == 2 and "192.0.2.1" not in str(rows)


def test_results_that_could_not_be_told_are_shown_but_not_saved(scans, send_all):
    scans.scan.chat.deliver.side_effect = RuntimeError
    failed = _scan(scans)
    assert failed.failure == "RuntimeError"
    assert scans.report(failed) == _vulnerable("web1")
    # The next scan tells them.
    scans.scan.chat.deliver.side_effect = None
    assert _scan(scans).verdict == "vulnerable"
    assert scans.scan.chat.deliver.await_count == 2


def test_a_server_is_scanned_once_at_a_time_in_every_process(scans, database):
    async def run():
        go = asyncio.Event()
        scans.scan.scanner.collect_now.side_effect = _after(go)
        await scans.start("web1", (), actor=None)
        running = scans.latest("web1")
        assert running.ended_at is None
        assert scans.stage(running.scan) is ScanStage.COLLECTING
        other = ServerScans(database, scans.scan, scans.log)
        assert other.stage(running.scan) is None
        for each in (scans, other):
            with pytest.raises(ServerError) as refused:
                await each.start("web1", (), actor=None)
            assert refused.value.code == "scan_running"
        # Another server is not held up, but a scheduled scan waits.
        await scans.start("db1", (), actor=None)
        with database.try_lock(ScanTimer.lock) as taken:
            assert not taken
        go.set()
        await _finish(scans)

    asyncio.run(run())
    # The refused ones left no record, and every lock is free again.
    assert scans.latest("web1").verdict == scans.latest("db1").verdict == "vulnerable"
    with database.try_lock(ScanTimer.lock) as taken:
        assert taken


def _after(go):
    async def collect(name):
        await go.wait()
        return Snapshot(name, AT)

    return collect


def test_nothing_starts_while_a_scheduled_scan_runs(scans, database):
    with database.try_lock(ScanTimer.lock), pytest.raises(ServerError) as refused:
        asyncio.run(scans.start("web1", (), actor=None))
    assert refused.value.code == "scan_running"
    assert scans.latest("web1") is None
    assert _scan(scans).verdict == "vulnerable"


def test_only_a_few_run_at_a_time(scans):
    async def run():
        go = asyncio.Event()
        scans.scan.scanner.collect_now.side_effect = _after(go)
        for name in ["db1", "web1", "web2"][:MOST_SCANS]:
            await scans.start(name, (), actor=None)
        with pytest.raises(ServerError) as refused:
            await scans.start("web3", (), actor=None)
        assert refused.value.code == "too_many_scans"
        go.set()
        await _finish(scans)
        await scans.start("web3", (), actor=None)
        await _finish(scans)

    asyncio.run(run())


def test_stopping_the_web_server_ends_the_scan(scans):
    async def run():
        never = asyncio.Event()
        scans.scan.scanner.collect_now.side_effect = _after(never)
        await scans.start("web1", (), actor=None)

    # asyncio.run cancels what still runs, as when `vuln-agent web` stops.
    asyncio.run(run())
    assert scans.latest("web1").failure == "CancelledError"


def test_only_registered_servers_are_scanned(scans):
    with pytest.raises(ServerError):
        asyncio.run(scans.start("192.0.2.1", (), actor=None))
    scans.scan.scanner.collect_now.assert_not_called()


def test_a_server_registered_again_does_not_get_the_old_ones_scan(scans, servers):
    _scan(scans)
    old = servers.get("web1")
    servers.remove("web1", actor=None)
    servers.add(old, actor=None)
    assert scans.latest("web1") is None


@pytest.mark.parametrize(
    "change", ["UPDATE server_scan_events SET detail = ''", "DELETE FROM server_scan_events"]
)
def test_the_app_can_only_add_to_the_record(scans, database, change):
    _scan(scans)
    with pytest.raises(psycopg.errors.InsufficientPrivilege), database.transaction() as connection:
        connection.execute(change)
