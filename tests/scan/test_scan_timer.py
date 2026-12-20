"""OPS-01: the scheduled scan runs every interval in the web process, one at a time."""

import asyncio
from datetime import timedelta
from unittest.mock import AsyncMock, create_autospec

import pytest

from agent.scan import ScanRunLog, ScanTimer, ScheduledScan
from agent.scan import scan_timer as module
from agent.scan.scan_timer import RETRY_SECONDS
from agent.storage import DatabaseError

HOURS = 3


@pytest.fixture
def runs(database, empty_database):
    return ScanRunLog(database)


@pytest.fixture
def scan():
    scan = create_autospec(ScheduledScan, instance=True)
    scan.run.return_value = []
    return scan


@pytest.fixture
def timer(database, scan, runs):
    """A timer of one web process. Call it again for another process."""

    def make(hours: float = HOURS) -> ScanTimer:
        return ScanTimer(database, scan, runs, ["email"], timedelta(hours=hours))

    return make


def events(database):
    with database.transaction() as connection:
        return connection.execute(
            "SELECT event, detail FROM scheduled_scan_runs ORDER BY id"
        ).fetchall()


def started_ago(database, minutes: int) -> None:
    with database.transaction() as connection:
        connection.execute(
            "INSERT INTO scheduled_scan_runs (at, event)"
            " VALUES (clock_timestamp() - make_interval(mins => %s), 'started')",
            (minutes,),
        )


def test_the_first_scan_runs_at_once_and_the_next_waits_the_interval(timer, scan, database):
    wait = asyncio.run(timer().run_if_due())
    scan.run.assert_awaited_once_with(["email"])
    assert wait == HOURS * 3600
    assert events(database) == [("started", ""), ("finished", "")]
    # Another process, or this one after a restart, does not scan again early.
    wait = asyncio.run(timer().run_if_due())
    scan.run.assert_awaited_once()
    assert HOURS * 3600 - 60 < wait <= HOURS * 3600


@pytest.mark.parametrize(("ago", "due"), [(40, True), (20, False)])
def test_the_set_interval_is_followed(timer, scan, database, ago, due):
    """VULN_AGENT_SCAN_HOURS sets the interval: here half an hour."""
    started_ago(database, ago)
    wait = asyncio.run(timer(hours=0.5).run_if_due())
    assert scan.run.await_count == (1 if due else 0)
    if not due:
        assert 9 * 60 < wait <= 10 * 60


def test_a_scan_still_running_makes_the_others_wait(timer, scan, database):
    """Two web processes: the second finds the lock taken and runs nothing."""
    started = asyncio.Event()
    finish = asyncio.Event()

    async def slow(channels):
        started.set()
        await finish.wait()
        return []

    scan.run.side_effect = slow

    async def both():
        first = asyncio.create_task(timer().run_if_due())
        await started.wait()
        second = await timer().run_if_due()
        finish.set()
        return await first, second

    first, second = asyncio.run(both())
    assert (first, second) == (HOURS * 3600, RETRY_SECONDS)
    scan.run.assert_awaited_once()
    assert events(database) == [("started", ""), ("finished", "")]


def test_a_scan_longer_than_the_interval_is_followed_at_once(timer, scan, database):
    started_ago(database, 4 * 60)
    asyncio.run(timer().run_if_due())
    scan.run.assert_awaited_once()


def test_a_due_scan_waits_unrecorded_while_nobody_would_hear(timer, scan, database):
    """OPS-01, WEB-02: such as when the only user stopped results and there is no channel."""
    scan.can_tell.return_value = False
    assert asyncio.run(timer().run_if_due()) == RETRY_SECONDS
    scan.can_tell.assert_called_once_with(["email"])
    scan.run.assert_not_awaited()
    assert events(database) == []
    # Once someone would, the scan overdue starts at once.
    scan.can_tell.return_value = True
    asyncio.run(timer().run_if_due())
    scan.run.assert_awaited_once_with(["email"])


def test_a_failed_scan_is_recorded_and_the_timer_goes_on(timer, scan, database):
    """The scan tells the channels itself; the run log keeps the error's type only."""
    scan.run.side_effect = OSError("web1.internal: the secret is hunter2")
    wait = asyncio.run(timer().run_if_due())
    assert wait == HOURS * 3600
    assert events(database) == [("started", ""), ("failed", "OSError")]


def test_nothing_stops_the_timer_but_cancelling_it(timer, monkeypatch):
    """A database that is down makes it wait and look again; the web server goes on."""
    sleep = AsyncMock()
    monkeypatch.setattr(module.asyncio, "sleep", sleep)
    running = timer()
    running.run_if_due = AsyncMock(side_effect=[DatabaseError("down"), 5.0, asyncio.CancelledError])
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(running.run_forever())
    assert [call.args[0] for call in sleep.await_args_list] == [RETRY_SECONDS, 5.0]


def test_the_interval_must_be_more_than_zero(database, scan, runs):
    with pytest.raises(ValueError):
        ScanTimer(database, scan, runs, ["email"], timedelta(0))


def test_the_latest_run_says_whether_it_is_running_and_how_it_ended(runs):
    """WEB-02: what the main conversation shows of the scheduled scan."""
    assert runs.latest() is None
    runs.started()
    running = runs.latest()
    assert (running.ended_at, running.failure) == (None, "")
    runs.failed("OSError")
    failed = runs.latest()
    assert failed.started_at == running.started_at
    assert failed.ended_at >= failed.started_at
    assert failed.failure == "OSError"
    runs.started()
    assert runs.latest().ended_at is None
    runs.finished()
    finished = runs.latest()
    assert finished.started_at > failed.started_at
    assert (finished.ended_at is not None, finished.failure) == (True, "")
