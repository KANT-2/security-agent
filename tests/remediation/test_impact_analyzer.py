from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import create_autospec

import pytest

from agent.access import OperatingSystem
from agent.packages import Inventory, Package
from agent.probes import FactCatalog, FactSpec, FactType
from agent.remediation import Impact, ImpactAnalyzer, Restart, ServiceState
from agent.remediation.kernel_release import newer_kernels
from agent.results import Finding, FixStatus, ServerReport, Unknown, UnknownReason
from agent.scan import ReportStore, Suppression, SuppressionStore, SuppressionTarget
from agent.servers import Server, ServerStore
from agent.snapshots import Snapshot, SnapshotStore

DEBIAN = "Debian:12"
SSH_CVE = "CVE-2024-6387"
KERNEL_CVE = "CVE-2024-1086"
RUNNING = "6.1.0-18-amd64"


def _openssh(server: str, version: str) -> Finding:
    return Finding(
        server, SSH_CVE, DEBIAN, "openssh-server", version, FixStatus.AVAILABLE, "1:9.2p1-2+deb12u3"
    )


def _kernel(server: str) -> Finding:
    return Finding(
        server,
        KERNEL_CVE,
        DEBIAN,
        f"linux-image-{RUNNING}",
        "6.1.76-1",
        FixStatus.AVAILABLE,
        "6.1.90-1",
    )


@pytest.fixture
def servers(database, empty_database):
    servers = ServerStore(database)
    for n, name in enumerate(("web1", "web2", "web3"), start=5):
        servers.add(Server(name, f"10.0.0.{n}", "scan", Path("/keys/scan"), "ssh-ed25519 AAAA"))
    return servers


@pytest.fixture
def stores(database, servers):
    catalog = FactCatalog(database)
    catalog.add(FactSpec("service.ssh.running", "service", "ssh", FactType.BOOLEAN, "running"))
    return ReportStore(database), SnapshotStore(database), catalog


def _scan(stores, server: str, *findings: Finding, kernels=(RUNNING,), **snapshot) -> None:
    reports, snapshots, _ = stores
    at = datetime.now(UTC) + timedelta(seconds=1)
    reports.save(ServerReport(server, findings, collected_at=at))
    system = OperatingSystem("debian", "12", "Debian GNU/Linux 12", RUNNING)
    packages = tuple(Package(f.ecosystem, f.package, f.version, f.location) for f in findings)
    snapshots.save(Snapshot(server, at, system, Inventory(packages, (), kernels), **snapshot))


def _analyze(stores, suppressions=None) -> dict[str, Impact]:
    return {i.advisory_id: i for i in ImpactAnalyzer(*stores, suppressions).analyze()}


def test_servers_with_the_same_vulnerability_are_listed_together(stores):
    """Each server with its installed version and the fixed version (#59)."""
    _scan(stores, "web1", _openssh("web1", "1:9.2p1-2"), facts={"service.ssh.running": True})
    _scan(
        stores, "web2", _openssh("web2", "1:9.2p1-2+deb12u1"), facts={"service.ssh.running": False}
    )
    [impact] = _analyze(stores).values()
    assert impact.advisory_id == SSH_CVE and impact.fixable
    assert [(s.server, s.version, s.fixed_version) for s in impact.servers] == [
        ("web1", "1:9.2p1-2", "1:9.2p1-2+deb12u3"),
        ("web2", "1:9.2p1-2+deb12u1", "1:9.2p1-2+deb12u3"),
    ]
    assert [s.services for s in impact.servers] == [
        (ServiceState("ssh", True),),
        (ServiceState("ssh", False),),
    ]
    assert {(s.restart, s.unknowns) for s in impact.servers} == {(Restart.SERVICES, ())}
    assert all(s.collected_at is not None for s in impact.servers)


def test_older_running_kernel_needs_a_reboot(stores):
    """A newer installed kernel waits for a reboot; without the list, that is unknown (#59)."""
    _scan(stores, "web1", _kernel("web1"), kernels=(RUNNING, "6.1.0-21-amd64"))
    _scan(stores, "web2", _kernel("web2"), kernels=(RUNNING,))
    _scan(stores, "web3", _kernel("web3"), kernels=None)
    impact = _analyze(stores)[KERNEL_CVE]
    assert [(s.server, s.restart, s.reboot_pending) for s in impact.servers] == [
        ("web1", Restart.REBOOT, True),
        ("web2", Restart.REBOOT, False),
        ("web3", Restart.REBOOT, None),
    ]
    assert impact.servers[2].unknowns == (
        Unknown("installed kernels", UnknownReason.NOT_COLLECTED),
    )


def test_services_that_could_not_be_read_are_unknown_with_a_reason(stores):
    """Not taken as no service affected (CHK-04, #59)."""
    denied = Unknown("ssh", UnknownReason.PERMISSION_DENIED, "systemctl refused")
    _scan(stores, "web1", _openssh("web1", "1:9.2p1-2"), missing={"service.ssh.running": denied})
    _scan(stores, "web2", _openssh("web2", "1:9.2p1-2"))
    stores[0].save(ServerReport("web3", (_openssh("web3", "1:9.2p1-2"),)))
    web1, web2, web3 = _analyze(stores)[SSH_CVE].servers
    assert (web1.services, web1.unknowns) == ((), (denied,))
    assert web2.services == ()
    assert [(u.subject, u.reason) for u in web2.unknowns] == [("ssh", UnknownReason.NOT_COLLECTED)]
    assert web3.collected_at is None
    assert [(u.subject, u.reason) for u in web3.unknowns] == [
        ("snapshot", UnknownReason.NOT_COLLECTED)
    ]


def test_package_without_a_catalog_fact_is_unknown(database, servers):
    """A server program whose services have no fact in the catalog."""
    stores = (ReportStore(database), SnapshotStore(database), FactCatalog(database))
    _scan(stores, "web1", _openssh("web1", "1:9.2p1-2"))
    [server] = _analyze(stores)[SSH_CVE].servers
    assert server.unknowns == (
        Unknown("ssh/sshd", UnknownReason.NOT_COLLECTED, "no service fact in the catalog"),
    )


def test_what_restarts_follows_the_package(stores):
    library = Finding("web1", "CVE-L", DEBIAN, "libssl3", "3.0.11", FixStatus.AVAILABLE, "3.0.13")
    app = Finding("web1", "GHSA-1", "PyPI", "django", "4.2.1", FixStatus.AVAILABLE, "4.2.2", "/srv")
    other = Finding("web1", "CVE-O", DEBIAN, "less", "590-2", FixStatus.NONE)
    _scan(stores, "web1", library, app, other)
    impacts = _analyze(stores)
    assert [impacts[a].servers[0].restart for a in ("CVE-L", "GHSA-1", "CVE-O")] == [
        Restart.LIBRARY_USERS,
        Restart.APPLICATION,
        Restart.UNKNOWN,
    ]


def test_fixable_and_widespread_come_first_without_addresses(stores):
    """Server names only, never addresses (SEC-04)."""
    unfixed = Finding("web1", "CVE-A", DEBIAN, "less", "590-2", FixStatus.NONE)
    _scan(stores, "web1", unfixed, _openssh("web1", "1:9.2p1-2"), _kernel("web1"))
    _scan(stores, "web2", _openssh("web2", "1:9.2p1-2"))
    impacts = ImpactAnalyzer(*stores).analyze()
    assert [i.advisory_id for i in impacts] == [SSH_CVE, KERNEL_CVE, "CVE-A"]
    assert "10.0.0." not in repr(impacts)
    assert [i.advisory_id for i in ImpactAnalyzer(*stores).analyze("web2")] == [SSH_CVE]


def test_suppressed_vulnerabilities_stay_and_are_marked(stores):
    """Suppressing hides from alerts, not from the impact (AGT-04)."""
    _scan(stores, "web1", _openssh("web1", "1:9.2p1-2"))
    _scan(stores, "web2", _openssh("web2", "1:9.2p1-2"))
    now = datetime.now(UTC)
    suppression = Suppression(
        1,
        SuppressionTarget.ADVISORY,
        SSH_CVE,
        "patched by hand",
        ("web1",),
        1,
        now,
        now + timedelta(days=1),
    )
    suppressions = create_autospec(SuppressionStore, instance=True)
    suppressions.active_for.side_effect = lambda s: [suppression] if s == "web1" else []
    [impact] = _analyze(stores, suppressions).values()
    assert [(s.server, s.suppressed) for s in impact.servers] == [("web1", True), ("web2", False)]


@pytest.mark.parametrize(
    ("installed", "newer"),
    [
        (("6.1.0-18-amd64", "6.1.0-21-amd64"), ("6.1.0-21-amd64",)),
        (("6.1.0-9-amd64", "6.1.0-18-amd64"), ()),
        (("6.10.0-1-amd64",), ("6.10.0-1-amd64",)),
    ],
)
def test_kernel_releases_compare_by_number(installed, newer):
    assert newer_kernels(RUNNING, installed) == newer
