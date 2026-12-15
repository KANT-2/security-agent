from datetime import UTC, datetime
from unittest.mock import create_autospec

import pytest

from agent.advisories import AdvisoryMatcher, AdvisoryUpdater
from agent.checks import CheckLanguage, CheckStore
from agent.results import ServerReport
from agent.scan import Evaluator, Scanner
from agent.snapshots import Collector, Snapshot, SnapshotStore

COLLECTED_AT = datetime(2026, 12, 15, 3, 0, tzinfo=UTC)


@pytest.fixture
def evaluator():
    """An evaluator whose matcher reports only the inventory's unknowns. No check is active."""
    matcher = create_autospec(AdvisoryMatcher, instance=True)
    matcher.match.side_effect = lambda server, found: ServerReport(server, unknowns=found.unknowns)
    checks = create_autospec(CheckStore, instance=True)
    checks.active_for.return_value = []
    return Evaluator(matcher, checks, create_autospec(CheckLanguage, instance=True))


@pytest.fixture
def scanner(servers, evaluator):
    """A scanner whose collector returns an empty snapshot. No snapshot is stored yet."""
    collector = create_autospec(Collector, instance=True)
    collector.collect.side_effect = lambda server, scheduled: Snapshot(server.name, COLLECTED_AT)
    snapshots = create_autospec(SnapshotStore, instance=True)
    snapshots.latest.return_value = None
    updater = create_autospec(AdvisoryUpdater, instance=True)
    return Scanner(servers, collector, snapshots, updater, evaluator)
