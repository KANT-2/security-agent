"""CHK-06: a snapshot is trusted until the server shows it may have changed since.

These run against the test SSH server, never a real one.
"""

import asyncio
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import create_autospec

import pytest

from agent.access import (
    ContainerLists,
    RootDecision,
    RootGrantStore,
    RootRequest,
    ServerState,
    commands,
)
from agent.probes import FactCatalog, FactSpec, FactType
from agent.results import Unknown, UnknownReason
from agent.servers import Server
from agent.snapshots import Collector, ServerChange, ServerChangeKind, Snapshot

# The server's clock when the snapshot was taken, its boot and its package database then.
TAKEN = 1797656323
BOOT = "cd31b777-ffa6-49f5-bffc-b3ce51cf0278"
PACKAGES = 1797580880
STATE = ServerState(datetime.fromtimestamp(TAKEN, UTC), BOOT, datetime.fromtimestamp(PACKAGES, UTC))
SSHD_LOGINS = RootRequest("web1", "sshd logins", "sshd authentication log")
NOW = datetime.fromtimestamp(TAKEN, UTC)

# Asking sudo whether the server has the rule of sshd's records (SRV-05).
SSHD_RULE = commands.sudo_allows(commands.sshd_logins().sudo)


def iso(seconds: int) -> str:
    return datetime.fromtimestamp(seconds, UTC).isoformat()


def state(boot: str = BOOT, packages: int = PACKAGES) -> str:
    return f"now\t{TAKEN + 3 * 3600}\nboot\t{boot}\npackages\t{packages}\n"


@pytest.fixture
def unchanged(lab):
    """The test server three hours on, with nothing that says it changed.

    Someone logged out an hour before the snapshot, and only the agent's key logged in since.
    """
    own = lab.authorized[0].get_fingerprint("sha256")
    lab.answers[str(commands.server_state())] = (0, state())
    lab.answers[str(commands.login_sessions())] = (0, f"{iso(TAKEN - 7200)}\t{iso(TAKEN - 3600)}\n")
    lab.answers[str(SSHD_RULE)] = (0, f"{commands.JOURNALCTL}\n")
    lab.answers[str(commands.sshd_logins())] = (
        0,
        f"since\t{TAKEN - 86400}\n{TAKEN - 7200}\t{'SHA256:' + 'b' * 43}\n{TAKEN + 60}\t{own}\n",
    )
    return lab


@pytest.fixture
def grants():
    """The user allowed reading sshd's records for good (SRV-05)."""
    grants = create_autospec(RootGrantStore, instance=True)
    grants.use.return_value = True
    return grants


@pytest.fixture
def collector(grants):
    catalog = create_autospec(FactCatalog, instance=True)
    catalog.all.return_value = []
    return Collector(catalog, grants)


def changed(lab, collector, snapshot=None):
    async def ask(server):
        return await collector.changed_since(server, snapshot or Snapshot("web1", NOW, state=STATE))

    return lab.run(ask)


def test_a_server_with_no_sign_of_change_keeps_its_snapshot(unchanged, collector, grants):
    """Nothing but the trust check runs: no package list, no fact (CHK-06, SEC-03)."""
    assert changed(unchanged, collector) is None
    assert unchanged.commands == [
        str(commands.server_state()),
        str(commands.login_sessions()),
        str(SSHD_RULE),
        str(commands.sshd_logins()),
    ]
    # Only a permanent grant serves a scheduled scan.
    grants.use.assert_called_once_with(SSHD_LOGINS, scheduled=True)


def test_a_server_whose_containers_are_read_is_always_collected_again(collector, grants):
    """#200: a container is replaced without a login or a package installed on the server."""
    grants.decision.return_value = RootDecision.ALWAYS
    server = Server("web1", "web1.internal", "scan", Path("/k"), "x")
    snapshot = Snapshot("web1", NOW, state=STATE)
    change = asyncio.run(collector.changed_since(server, snapshot))
    assert change.kind == "not confirmed"
    grants.decision.assert_called_once_with(ContainerLists.request("web1"))


@pytest.mark.parametrize(
    ("answers", "kind"),
    [
        ({"server_state": state(boot="0" * 8 + "-0000-0000-0000-" + "0" * 12)}, "rebooted"),
        ({"server_state": state(packages=PACKAGES + 600)}, "packages changed"),
        ({"login_sessions": f"{iso(TAKEN + 600)}\t{iso(TAKEN + 900)}\n"}, "shell login"),
        ({"login_sessions": f"{iso(TAKEN - 600)}\topen\n"}, "shell login"),
        (
            {"sshd_logins": f"since\t{TAKEN - 60}\n{TAKEN + 600}\t{'SHA256:' + 'b' * 43}\n"},
            "shell login",
        ),
        ({"sshd_logins": f"since\t{TAKEN - 60}\n{TAKEN + 600}\tpassword\n"}, "shell login"),
    ],
)
def test_a_login_new_packages_or_a_boot_mean_collecting_again(unchanged, collector, answers, kind):
    for name, output in answers.items():
        unchanged.answers[str(getattr(commands, name)())] = (0, output)
    change = changed(unchanged, collector)
    assert change == ServerChange(ServerChangeKind(kind))
    # The first sign is enough: nothing more is read.
    assert str(commands.list_dpkg_packages()) not in unchanged.commands


@pytest.mark.parametrize(
    ("broken", "detail"),
    [
        ("server_state", "server state: collection failed"),
        ("login_sessions", "login records: collection failed"),
        ("sudo_allows", "sshd logins: root required, no sudo rule"),
        ("sshd_logins", "sshd logins: collection failed"),
    ],
)
def test_records_that_cannot_be_read_mean_collecting_again(unchanged, collector, broken, detail):
    """CHK-04: what cannot be confirmed is not taken as unchanged. A server without the sudo
    rule of sshd's records is collected again every time (SRV-05)."""
    command = SSHD_RULE if broken == "sudo_allows" else getattr(commands, broken)()
    unchanged.answers[str(command)] = (1, "")
    change = changed(unchanged, collector)
    assert change.kind is ServerChangeKind.NOT_CONFIRMED
    assert change.detail.startswith(detail)
    assert "127.0.0.1" not in str(change)


def test_sshd_records_that_begin_after_the_snapshot_are_not_enough(unchanged, collector):
    """A journal trimmed since the snapshot may have lost a login (CHK-04)."""
    unchanged.answers[str(commands.sshd_logins())] = (0, f"since\t{TAKEN + 60}\n")
    change = changed(unchanged, collector)
    assert change == ServerChange(
        ServerChangeKind.NOT_CONFIRMED,
        "sshd logins: collection failed, the records begin after the snapshot",
    )


def test_without_a_permanent_grant_the_snapshot_is_not_trusted(unchanged, collector, grants):
    grants.use.return_value = False
    change = changed(unchanged, collector)
    assert change == ServerChange(
        ServerChangeKind.NOT_CONFIRMED, "sshd logins: root required, not allowed"
    )


def test_a_fact_accepted_since_means_collecting_again(unchanged, collector):
    """A server where nothing changes would otherwise never be read for it. One that could not be
    read is known: asking again would give the same answer."""
    old, new = (FactSpec(name, "tcp", "23", FactType.BOOLEAN, "open") for name in ("a.x", "a.y"))
    gone = Unknown("a.x", UnknownReason.ROOT_REQUIRED)
    before = Snapshot("web1", NOW, missing={"a.x": gone}, state=STATE)
    collector.catalog.all.return_value = [old]
    assert changed(unchanged, collector, before) is None
    unchanged.commands.clear()
    collector.catalog.all.return_value = [old, new]
    change = changed(unchanged, collector, before)
    assert change == ServerChange(ServerChangeKind.NEW_FACTS, "a.y")
    # The server is not asked: the answer is in the catalog.
    assert unchanged.commands == []
    after = Snapshot("web1", NOW, facts={"a.y": False}, missing={"a.x": gone}, state=STATE)
    assert changed(unchanged, collector, after) is None


def test_a_snapshot_without_its_state_is_not_trusted(unchanged, collector):
    """Snapshots taken before, or whose state could not be read, are collected again."""
    change = changed(unchanged, collector, Snapshot("web1", NOW))
    assert change.kind is ServerChangeKind.NOT_CONFIRMED
    assert unchanged.commands == []


def test_collecting_keeps_the_servers_state(unchanged, collector):
    """It is read first, so a change made while collecting counts as one made after."""
    unchanged.answers[str(commands.server_state())] = (
        0,
        state().replace(str(TAKEN + 3 * 3600), str(TAKEN)),
    )

    async def collect(server):
        return await collector.collect(server)

    snapshot = unchanged.run(collect)
    assert snapshot.state == STATE
    assert unchanged.commands[:2] == [str(commands.os_release()), str(commands.server_state())]


def test_a_state_that_cannot_be_read_does_not_stop_collecting(unchanged, collector):
    unchanged.answers[str(commands.server_state())] = (1, "")

    async def collect(server):
        return await collector.collect(server)

    snapshot = unchanged.run(collect)
    assert snapshot.state is None
    assert snapshot.system is not None
