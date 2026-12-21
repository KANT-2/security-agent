import asyncio
from datetime import UTC, datetime
from unittest.mock import create_autospec

import pytest

from agent.access import (
    NO_RULE,
    NOT_ALLOWED,
    OperatingSystem,
    RootDecision,
    RootGrantStore,
    RootRequest,
    commands,
)
from agent.packages import COLLECTORS, Inventory, OutsidePackage, Package, PackageCollector
from agent.probes import FactCatalog, FactSpec, FactType, Probe
from agent.probes import registry as probe_registry
from agent.results import Unknown, UnknownError, UnknownReason
from agent.snapshots import Collector, Snapshot

PASSWORDS = FactSpec(
    "sshd.password_authentication",
    "file",
    "/etc/ssh/sshd_config",
    FactType.BOOLEAN,
    key="PasswordAuthentication",
    parser="sshd_config",
)
SHADOW_MODE = FactSpec("shadow.mode", "file", "/etc/shadow", FactType.NUMBER, key="mode")


@pytest.fixture
def collect(monkeypatch):
    """The only package collector. Set `return_value` or `side_effect`."""
    collector = create_autospec(PackageCollector, instance=True)
    collector.supports.return_value = True
    collector.label = "fake packages"
    collector.collect.return_value = Inventory()
    monkeypatch.setattr("agent.packages.registry.COLLECTORS", {"fake": collector})
    return collector.collect


@pytest.fixture
def probe(monkeypatch):
    """The probe every catalog entry uses. Set `read.return_value` or `read.side_effect`."""
    fake = create_autospec(Probe, instance=True)
    monkeypatch.setitem(probe_registry.PROBES, "file", fake)
    return fake


@pytest.fixture
def collector(open_session):
    catalog = create_autospec(FactCatalog, instance=True)
    catalog.all.return_value = [PASSWORDS, SHADOW_MODE]
    return Collector(catalog, create_autospec(RootGrantStore, instance=True), open_session)


def test_packages_and_catalog_facts_are_collected(collector, servers, system, collect, probe):
    openssh = Package("Debian:12", "openssh", "1:9.2p1-2+deb12u2")
    skipped = Unknown("/home", UnknownReason.INCOMPLETE)
    collect.return_value = Inventory((openssh,), (skipped,))
    probe.read.side_effect = lambda target, spec: {PASSWORDS: False, SHADOW_MODE: 0o640}[spec]

    snapshot = asyncio.run(collector.collect(servers.get("web1")))

    assert (snapshot.server, snapshot.system) == ("web1", system.return_value)
    assert snapshot.collected_at.tzinfo is UTC
    assert snapshot.inventory == Inventory((openssh,), (skipped,))
    assert snapshot.facts == {PASSWORDS.name: False, SHADOW_MODE.name: 0o640}
    # Probes get the catalog entries and nothing else (CHK-06).
    assert [call.args[1] for call in probe.read.call_args_list] == [PASSWORDS, SHADOW_MODE]


def test_installed_kernels_reach_the_snapshot(collector, servers, system, collect, probe):
    """They tell whether a newer kernel waits for a reboot (#59)."""
    collect.return_value = Inventory(kernels=("6.1.0-21-amd64", "6.1.0-18-amd64"))
    probe.read.return_value = False
    snapshot = asyncio.run(collector.collect(servers.get("web1")))
    assert snapshot.inventory.kernels == ("6.1.0-18-amd64", "6.1.0-21-amd64")


def test_kernels_no_collector_read_are_not_known(collector, servers, system, collect, probe):
    """None, not an empty list: a server with no kernel installed is another thing (CHK-04)."""
    probe.read.return_value = False
    snapshot = asyncio.run(collector.collect(servers.get("web1")))
    assert snapshot.inventory.kernels is None


def test_facts_that_cannot_be_read_are_missing_with_their_reason(
    collector, servers, system, collect, probe
):
    denied = UnknownError("/etc/ssh/sshd_config", UnknownReason.ROOT_REQUIRED)
    probe.read.side_effect = lambda target, spec: _raise(denied) if spec is PASSWORDS else 0o640
    collect.side_effect = UnknownError("packages", UnknownReason.PERMISSION_DENIED)

    snapshot = asyncio.run(collector.collect(servers.get("web1")))

    assert snapshot.facts == {SHADOW_MODE.name: 0o640}
    assert snapshot.missing == {PASSWORDS.name: denied.unknown}
    assert [u.reason for u in snapshot.inventory.unknowns] == [UnknownReason.PERMISSION_DENIED]


def test_unidentified_server_has_every_fact_missing(collector, servers, system, collect, probe):
    failed = UnknownError("web1", UnknownReason.HOST_KEY_MISMATCH)
    system.side_effect = failed

    snapshot = asyncio.run(collector.collect(servers.get("web1")))

    assert snapshot.system is None
    assert snapshot.inventory.unknowns == (failed.unknown,)
    assert snapshot.missing == {PASSWORDS.name: failed.unknown, SHADOW_MODE.name: failed.unknown}
    collect.assert_not_awaited()
    probe.read.assert_not_awaited()


def test_unreachable_server_does_not_fail_the_scan(collector, servers, open_session, probe):
    """Other servers in the same scan still get their reports."""
    failed = UnknownError("web1", UnknownReason.CONNECTION_FAILED)
    open_session.return_value.__aenter__.side_effect = failed

    snapshot = asyncio.run(collector.collect(servers.get("web1")))

    assert (snapshot.system, snapshot.inventory.unknowns) == (None, (failed.unknown,))
    assert set(snapshot.missing) == {PASSWORDS.name, SHADOW_MODE.name}
    probe.read.assert_not_awaited()


@pytest.mark.parametrize(
    ("result", "detail"),
    [
        (ValueError("PasswordAuthentication yes # hunter2"), "ValueError"),
        ("PasswordAuthentication yes # hunter2", "not a boolean value"),
    ],
)
def test_fact_a_probe_fails_on_is_missing_without_its_contents(
    collector, servers, system, collect, probe, result, detail
):
    """CHK-06: a parser fault or a value of another shape never reaches the snapshot."""

    def read(target, spec):
        if spec is SHADOW_MODE:
            return 0o640
        if isinstance(result, Exception):
            raise result
        return result

    probe.read.side_effect = read
    snapshot = asyncio.run(collector.collect(servers.get("web1")))

    assert snapshot.facts == {SHADOW_MODE.name: 0o640}
    missing = snapshot.missing[PASSWORDS.name]
    assert (missing.reason, missing.detail) == (UnknownReason.COLLECTION_FAILED, detail)
    assert "hunter2" not in repr(snapshot)


def test_fact_of_a_removed_probe_is_missing(collector, servers, system, collect, probe):
    collector.catalog.all.return_value = [PASSWORDS, FactSpec("x", "gone", "/x", FactType.TEXT)]
    snapshot = asyncio.run(collector.collect(servers.get("web1")))
    assert snapshot.missing["x"].reason is UnknownReason.COLLECTION_FAILED


def test_package_collector_fault_is_unknown(collector, servers, system, collect, probe):
    collect.side_effect = KeyError("Package: openssh")
    probe.read.return_value = False
    snapshot = asyncio.run(collector.collect(servers.get("web1")))
    [unknown] = snapshot.inventory.unknowns
    assert (unknown.reason, unknown.detail) == (UnknownReason.COLLECTION_FAILED, "KeyError")


def _missing(**reasons):
    """A snapshot of web1 whose facts are missing for the given reasons and details."""
    missing = {name: Unknown(name, reason, detail) for name, (reason, detail) in reasons.items()}
    return Snapshot("web1", datetime.now(UTC), missing=missing)


def test_files_left_unread_for_want_of_leave_are_asked_about(collector):
    """SRV-05: the request is built from the catalog. A DENY is not asked about again."""
    collector.grants.decision.side_effect = lambda request: (
        RootDecision.DENY if request.fact == SHADOW_MODE.name else None
    )
    root = (UnknownReason.ROOT_REQUIRED, NOT_ALLOWED)
    snapshot = _missing(**{PASSWORDS.name: root, SHADOW_MODE.name: root})

    assert collector.root_requests(snapshot) == [
        RootRequest("web1", PASSWORDS.name, "/etc/ssh/sshd_config")
    ]


def test_server_without_the_sudo_rule_asks_for_nothing(collector):
    """SRV-05: no decision would let the file be read, so the fact is just unknown."""
    collector.grants.decision.return_value = None
    snapshot = _missing(
        **{
            PASSWORDS.name: (UnknownReason.ROOT_REQUIRED, NO_RULE),
            SHADOW_MODE.name: (UnknownReason.PERMISSION_DENIED, ""),
        }
    )

    assert collector.root_requests(snapshot) == []
    collector.grants.decision.assert_not_called()


def test_values_from_checks_or_the_model_never_reach_a_command(lab, database, empty_database):
    """Commands run on the test server depend only on the catalog and the server registration.

    The collector takes no check, and what the model proposes is not collected until an
    administrator accepts it.
    """
    catalog = FactCatalog(database)
    catalog.add(FactSpec("shadow.mode", "file", "/etc/shadow", FactType.NUMBER, key="mode"))
    catalog.add(FactSpec("ssh.running", "service", "ssh", FactType.BOOLEAN, key="running"))
    proposal = FactSpec("model.idea", "file", "/srv/from-the-model", FactType.BOOLEAN, key="exists")
    catalog.propose(proposal)
    shadow, ssh = commands.file_status("/etc/shadow"), commands.service_status("ssh")
    lab.answers[str(shadow)] = (0, "640 0 42 root shadow regular file\n")
    lab.answers[str(ssh)] = (0, "manager\tsystemd\nload\tLoadState=loaded\nactive\tactive\n")
    collector = Collector(catalog, create_autospec(RootGrantStore, instance=True))

    snapshot = lab.run(collector.collect)

    assert snapshot.facts == {"shadow.mode": 0o640, "ssh.running": True}
    assert {str(shadow), str(ssh)} <= set(lab.commands)
    assert not any("from-the-model" in command for command in lab.commands)


def test_every_distribution_collector_has_an_ecosystem():
    from agent.ecosystems import distro_ecosystem

    for distro_id in {i for collector in COLLECTORS.values() for i in collector.distro_ids}:
        assert distro_ecosystem(OperatingSystem(distro_id, "1", distro_id, "6.1"))


def _raise(error):
    raise error


def test_packages_that_cannot_be_kept_are_counted(collector, servers, system, collect, probe):
    """SEC-06, CHK-04: a server chooses these texts. One bad package costs no other package."""
    good = Package("npm", "lodash", "4.17.20", "/srv/내 앱/node_modules")
    bad = [
        Package("npm", "x", "1.0\nweb1: ok", "/srv"),
        Package("npm", "x\x00", "1.0", "/srv"),
        Package("npm", "x" * 257, "1.0", "/srv"),
        Package("npm", "x", "1" * 257, "/srv"),
        Package("npm", "x", "1.0", "/srv" * 400),
        Package("npm", "x", "1.0", "/srv/\u202e"),
    ]
    collect.return_value = Inventory((*bad, good), kernels=("6.1.0-21-amd64", "6\n1"))
    probe.read.return_value = False
    snapshot = asyncio.run(collector.collect(servers.get("web1")))
    assert snapshot.inventory.packages == (good,)
    assert snapshot.inventory.kernels == ("6.1.0-21-amd64",)
    [unknown] = snapshot.inventory.unknowns
    assert (unknown.subject, unknown.reason) == ("fake packages", UnknownReason.INCOMPLETE)
    assert unknown.detail == "7 packages have a name, version or place that cannot be used"


def test_a_server_with_too_many_packages_is_incomplete(
    collector, servers, system, collect, probe, monkeypatch
):
    monkeypatch.setattr("agent.snapshots.collector.MOST_PACKAGES", 2)
    packages = tuple(Package("npm", f"p{n}", "1.0", "/srv") for n in range(3))
    collect.return_value = Inventory(packages)
    probe.read.return_value = False
    snapshot = asyncio.run(collector.collect(servers.get("web1")))
    assert snapshot.inventory.packages == packages[:2]
    assert [u.detail for u in snapshot.inventory.unknowns] == [
        "the server has more than 2 packages"
    ]


def test_packages_of_other_repositories_count_against_a_limit_too(
    collector, servers, system, collect, probe, monkeypatch
):
    monkeypatch.setattr("agent.snapshots.collector.MOST_PACKAGES", 2)
    outside = tuple(OutsidePackage("dpkg", f"p{n}", "1.0", "Docker") for n in range(3))
    collect.return_value = Inventory(outside=outside)
    probe.read.return_value = False
    snapshot = asyncio.run(collector.collect(servers.get("web1")))
    assert snapshot.inventory.outside == outside[:2]
    assert [u.detail for u in snapshot.inventory.unknowns] == [
        "the server has more than 2 packages"
    ]


@pytest.mark.parametrize("value", ["no\x00", "a\nb", "a" * 4097, ("ok", "a\u2028b")])
def test_text_that_is_not_one_line_is_not_kept_as_a_fact(
    collector, servers, system, collect, probe, value
):
    """SEC-06: the database cannot save some of it, and all of it could pose as other lines."""
    many = isinstance(value, tuple)
    banner = FactSpec("ssh.banner", "file", "/etc/issue", FactType.TEXT, many=many, reason="test")
    collector.catalog.all.return_value = [banner]
    probe.read.return_value = value
    snapshot = asyncio.run(collector.collect(servers.get("web1")))
    assert snapshot.facts == {}
    assert snapshot.missing[banner.name].reason is UnknownReason.COLLECTION_FAILED
