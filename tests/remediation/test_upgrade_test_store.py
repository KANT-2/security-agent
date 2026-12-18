"""Simulated upgrades are kept so each package version of a release is tested once (#60)."""

from datetime import UTC, datetime

import psycopg
import pytest

from agent.remediation import (
    Restart,
    ServerImpact,
    Simulation,
    SimulationOutcome,
    UpgradeAnalyzer,
    UpgradeTarget,
    UpgradeTester,
    UpgradeTestStore,
)
from agent.results import FixStatus

TARGET = UpgradeTarget("Debian:12", "openssl", "3.0.13-1~deb12u1")
PASSED = Simulation(
    SimulationOutcome.PASSED,
    ("libssl3",),
    ("openssl",),
    ("libssl1.1",),
    "",
    "docker.io/library/debian:12",
    datetime(2026, 12, 18, tzinfo=UTC),
)


class CountingTester(UpgradeTester):
    def __init__(self, simulation):
        self.simulation = simulation
        self.targets = []

    def simulate(self, target):
        self.targets.append(target)
        return self.simulation


@pytest.fixture
def store(database, empty_database):
    return UpgradeTestStore(database)


def _impact(server):
    return ServerImpact(
        server,
        TARGET.ecosystem,
        TARGET.package,
        "3.0.11-1~deb12u2",
        FixStatus.AVAILABLE,
        TARGET.version,
        None,
        Restart.LIBRARY_USERS,
    )


def test_kept_simulation_is_read_back(store):
    store.add(TARGET, PASSED)
    assert store.get(TARGET) == PASSED
    assert store.get(UpgradeTarget("Debian:12", "openssl", "3.0.14-1~deb12u1")) is None


def test_same_package_version_is_simulated_once_for_every_server(store):
    tester = CountingTester(PASSED)
    analyzer = UpgradeAnalyzer(tester, store)
    first, second = analyzer.test(_impact("web1")), analyzer.test(_impact("db1"))
    assert tester.targets == [TARGET]
    assert first.simulation == second.simulation == PASSED
    assert (first.server, second.server) == ("web1", "db1")


def test_unknown_simulation_is_tried_again(store):
    tester = CountingTester(Simulation.unknown("no test environment"))
    analyzer = UpgradeAnalyzer(tester, store)
    analyzer.test(_impact("web1"))
    analyzer.test(_impact("web1"))
    assert tester.targets == [TARGET, TARGET]
    with pytest.raises(ValueError):
        store.add(TARGET, Simulation.unknown("no test environment"))


def test_first_kept_simulation_stays(store):
    store.add(TARGET, PASSED)
    store.add(
        TARGET,
        Simulation(
            SimulationOutcome.FAILED, reason="E: broken", image="i", tested_at=datetime.now(UTC)
        ),
    )
    assert store.get(TARGET) == PASSED


def test_app_cannot_change_or_delete_a_kept_simulation(store, database):
    store.add(TARGET, PASSED)
    with pytest.raises(psycopg.errors.InsufficientPrivilege), database.transaction() as c:
        c.execute("UPDATE upgrade_tests SET outcome = 'failed'")
    with pytest.raises(psycopg.errors.InsufficientPrivilege), database.transaction() as c:
        c.execute("DELETE FROM upgrade_tests")


def test_simulation_that_cannot_be_kept_is_still_given(store, monkeypatch, caplog):
    def broken(*args):
        raise RuntimeError("could not reach db.internal")

    monkeypatch.setattr(store, "add", broken)
    test = UpgradeAnalyzer(CountingTester(PASSED), store).test(_impact("web1"))
    assert test.simulation == PASSED
    assert "db.internal" not in caplog.text
