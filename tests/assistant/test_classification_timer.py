"""AGT-05: new vulnerabilities are classified and checks written every day by the web process."""

import asyncio
from datetime import date, timedelta
from unittest.mock import create_autospec

import pytest

from agent.assistant import (
    CLASSIFY_LOCK,
    ClassificationJob,
    ClassificationRunLog,
    ClassificationTimer,
)
from agent.notify import NotificationError
from agent.scan import ScanRunLog, ScanTimer, ScheduledScan
from agent.scan.job_timer import RETRY_SECONDS
from agent.storage import Database

SINCE = date(2026, 12, 1)
DAY = 24 * 3600


@pytest.fixture
def jobs():
    """The jobs made, one for each run."""
    return []


@pytest.fixture
def timer(database, empty_database, jobs):
    def make_job():
        job = create_autospec(ClassificationJob, instance=True)
        job.can_tell.return_value = True
        job.run.side_effect = timer.failure
        jobs.append(job)
        return job

    timer = ClassificationTimer(
        database, make_job, ClassificationRunLog(database), SINCE, ["email"], timedelta(days=1)
    )
    timer.failure = None
    return timer


def events(database, table="classification_runs"):
    with database.transaction() as connection:
        return connection.execute(f"SELECT event, detail FROM {table} ORDER BY id").fetchall()


def test_it_runs_at_once_and_then_every_day_telling_only_what_is_new(timer, jobs, database):
    assert asyncio.run(timer.run_if_due()) == DAY
    jobs[-1].run.assert_awaited_once_with(SINCE, ["email"], only_new=True)
    assert events(database) == [("started", ""), ("finished", "")]
    made = len(jobs)
    # Another process, or this one after a restart, does not ask again early.
    assert DAY - 60 < asyncio.run(timer.run_if_due()) <= DAY
    assert len(jobs) == made


def test_a_failure_is_told_and_recorded_by_its_type(timer, jobs, database):
    timer.failure = OSError("web1.internal: the secret is hunter2")
    assert asyncio.run(timer.run_if_due()) == DAY
    jobs[-1].tell_failure.assert_awaited_once_with("OSError", ["email"])
    assert events(database) == [("started", ""), ("failed", "OSError")]


def test_a_channel_that_failed_is_not_told_as_a_failed_classification(timer, jobs, database):
    """Its result was posted in the chat already."""
    timer.failure = NotificationError("email failed", deliveries=[])
    asyncio.run(timer.run_if_due())
    jobs[-1].tell_failure.assert_not_awaited()
    assert events(database)[-1] == ("failed", "NotificationError")


def test_the_command_and_the_timer_do_not_run_together(timer, jobs, database):
    with database.try_lock(CLASSIFY_LOCK) as taken:
        assert taken
        assert asyncio.run(timer.run_if_due()) == RETRY_SECONDS
    assert jobs == [] and events(database) == []


def test_it_neither_delays_nor_is_delayed_by_the_scheduled_scan(timer, database, postgres):
    """AGT-05, OPS-01: each has its own lock and its own log, so a slow model holds up no scan."""
    scan = create_autospec(ScheduledScan, instance=True)
    # Each holds a connection for its lock while it runs.
    with Database(postgres.app_url, max_size=2) as other:
        scans = ScanTimer(other, scan, ScanRunLog(other), [], timedelta(hours=3))

        async def slowly(*args, **more):
            assert await scans.run_if_due() == 3 * 3600

        timer.failure = slowly
        asyncio.run(timer.run_if_due())
    scan.run.assert_awaited_once_with([])
    assert (
        events(database, "scheduled_scan_runs")
        == events(database)
        == [
            ("started", ""),
            ("finished", ""),
        ]
    )
