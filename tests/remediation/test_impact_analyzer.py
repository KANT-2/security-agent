from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import create_autospec

import pytest

from agent.access import OperatingSystem
from agent.advisories import Advisory, AdvisoryStore
from agent.packages import Inventory, Package
from agent.probes import FactCatalog, FactSpec, FactType
from agent.remediation import Impact, ImpactAnalyzer, Restart, ServiceState
from agent.remediation.kernel_release import newer_kernels
from agent.results import Finding, FixStatus, ServerReport, Severity, Unknown, UnknownReason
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
    for name in ("ssh", "sshd"):
        spec = FactSpec(f"service.{name}.running", "service", name, FactType.BOOLEAN, "running")
        catalog.add(spec)
    return ReportStore(database), SnapshotStore(database), catalog


def _running(ssh: bool) -> dict[str, bool]:
    return {"service.ssh.running": ssh, "service.sshd.running": ssh}


def _scan(
    stores, server: str, *findings: Finding, kernels=(RUNNING,), running=RUNNING, **snapshot
) -> None:
    reports, snapshots, _ = stores
    at = datetime.now(UTC) + timedelta(seconds=1)
    reports.save(ServerReport(server, findings, collected_at=at))
    system = OperatingSystem("debian", "12", "Debian GNU/Linux 12", running)
    packages = tuple(Package(f.ecosystem, f.package, f.version, f.location) for f in findings)
    snapshots.save(Snapshot(server, at, system, Inventory(packages, (), kernels), **snapshot))


def _analyze(stores, suppressions=None, advisories=None) -> dict[str, Impact]:
    analyzer = ImpactAnalyzer(*stores, suppressions, advisories)
    return {i.advisory_id: i for i in analyzer.analyze()}


def test_servers_with_the_same_vulnerability_are_listed_together(stores):
    """Each server with its installed version and the fixed version (#59)."""
    _scan(stores, "web1", _openssh("web1", "1:9.2p1-2"), facts=_running(True))
    _scan(stores, "web2", _openssh("web2", "1:9.2p1-2+deb12u1"), facts=_running(False))
    [impact] = _analyze(stores).values()
    assert impact.advisory_id == SSH_CVE and impact.fixable
    assert [(s.server, s.version, s.fixed_version) for s in impact.servers] == [
        ("web1", "1:9.2p1-2", "1:9.2p1-2+deb12u3"),
        ("web2", "1:9.2p1-2+deb12u1", "1:9.2p1-2+deb12u3"),
    ]
    assert [s.services for s in impact.servers] == [
        (ServiceState("ssh", True), ServiceState("sshd", True)),
        (ServiceState("ssh", False), ServiceState("sshd", False)),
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
    unread = Unknown("sshd", UnknownReason.NOT_COLLECTED, "not read in the latest snapshot")
    assert (web1.services, web1.unknowns) == ((), (denied, unread))
    assert web2.services == ()
    assert [(u.subject, u.reason) for u in web2.unknowns] == [
        ("ssh", UnknownReason.NOT_COLLECTED),
        ("sshd", UnknownReason.NOT_COLLECTED),
    ]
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
        Unknown("ssh", UnknownReason.NOT_COLLECTED, "no service fact in the catalog"),
        Unknown("sshd", UnknownReason.NOT_COLLECTED, "no service fact in the catalog"),
    )


def test_service_names_the_catalog_lacks_are_unknown_even_when_another_was_read(database, servers):
    """On Red Hat there is no ssh unit, so ssh is not running: that must not hide sshd (CHK-04)."""
    catalog = FactCatalog(database)
    catalog.add(FactSpec("service.ssh.running", "service", "ssh", FactType.BOOLEAN, "running"))
    stores = (ReportStore(database), SnapshotStore(database), catalog)
    _scan(stores, "web1", _openssh("web1", "1:9.2p1-2"), facts={"service.ssh.running": False})
    [server] = _analyze(stores)[SSH_CVE].servers
    assert server.services == (ServiceState("ssh", False),)
    assert server.unknowns == (
        Unknown("sshd", UnknownReason.NOT_COLLECTED, "no service fact in the catalog"),
    )


def test_version_the_latest_snapshot_did_not_read_is_unknown(stores):
    """A later scan that could not reach the server keeps the finding open with its old version,
    which may have changed since (CHK-04)."""
    reports, snapshots, _ = stores
    _scan(stores, "web1", _openssh("web1", "1:9.2p1-2"), facts=_running(True))
    later = datetime.now(UTC) + timedelta(minutes=5)
    failed = Unknown("web1", UnknownReason.CONNECTION_FAILED)
    reports.save(ServerReport("web1", unknowns=(failed,), collected_at=later))
    snapshots.save(Snapshot("web1", later, None, Inventory((), (failed,))))
    [server] = _analyze(stores)[SSH_CVE].servers
    assert server.collected_at == later and server.found_at < later
    assert (server.unknowns[0].subject, server.unknowns[0].reason) == (
        "openssh-server",
        UnknownReason.INCOMPLETE,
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
    # Nothing reads which processes use them, so that is unknown, not "nothing to restart".
    assert [impacts[a].servers[0].unknowns[0].subject for a in ("CVE-L", "GHSA-1", "CVE-O")] == [
        "library users",
        "application",
        "restart",
    ]


@pytest.mark.parametrize(
    "package",
    [
        "linux-aws",
        "linux-hwe-6.8",
        "linux-oem-6.5",
        "linux-raspi",
        "linux-oracle-6.8",
        "linux-vmware-6.17",
        "linux-realtime",
        "linux-6.1",
        "kernel-default",
        "kernel-rt",
        "kernel-modules-core",
        "linux-edge",
        "linux-rpi4",
    ],
)
def test_kernels_of_every_supported_distribution_need_a_reboot(stores, package):
    kernel = Finding("web1", "CVE-K", DEBIAN, package, "1", FixStatus.AVAILABLE, "2")
    _scan(stores, "web1", kernel)
    assert _analyze(stores)["CVE-K"].servers[0].restart is Restart.REBOOT


@pytest.mark.parametrize("package", ["linux-firmware", "linux-pam", "kernel-firmware"])
def test_packages_named_like_kernels_are_not_kernels(stores, package):
    finding = Finding("web1", "CVE-F", DEBIAN, package, "1", FixStatus.AVAILABLE, "2")
    _scan(stores, "web1", finding)
    assert _analyze(stores)["CVE-F"].servers[0].restart is not Restart.REBOOT


def test_fixable_and_widespread_come_first_without_addresses(stores):
    """Server names only, never addresses (SEC-04)."""
    unfixed = Finding("web1", "CVE-A", DEBIAN, "less", "590-2", FixStatus.NONE)
    _scan(stores, "web1", unfixed, _openssh("web1", "1:9.2p1-2"), _kernel("web1"))
    _scan(stores, "web2", _openssh("web2", "1:9.2p1-2"))
    impacts = ImpactAnalyzer(*stores).analyze()
    assert [i.advisory_id for i in impacts] == [SSH_CVE, KERNEL_CVE, "CVE-A"]
    assert "10.0.0." not in repr(impacts)
    assert [i.advisory_id for i in ImpactAnalyzer(*stores).analyze("web2")] == [SSH_CVE]


def test_order_counts_servers_not_findings(stores):
    """A kernel vulnerability with four packages on one server comes after one on three servers."""
    kernel = [
        Finding("web1", "CVE-K", DEBIAN, name, "1", FixStatus.AVAILABLE, "2")
        for name in ("kernel", "kernel-core", "kernel-modules", "kernel-modules-core")
    ]
    _scan(stores, "web1", *kernel, _openssh("web1", "1:9.2p1-2"))
    _scan(stores, "web2", _openssh("web2", "1:9.2p1-2"))
    _scan(stores, "web3", _openssh("web3", "1:9.2p1-2"))
    impacts = ImpactAnalyzer(*stores).analyze()
    assert [(i.advisory_id, i.server_count) for i in impacts] == [(SSH_CVE, 3), ("CVE-K", 1)]


def test_the_more_severe_comes_before_the_more_widespread(stores):
    """#39: the highest severity on any server counts. Fixable ones still come first."""
    rare = Finding("web1", "CVE-R", DEBIAN, "xz", "1", FixStatus.AVAILABLE, "2")
    worst = replace(rare, advisory_id="CVE-W", fix=FixStatus.NONE, severity=Severity.CRITICAL)
    _scan(stores, "web1", replace(rare, severity=Severity.HIGH), worst, _openssh("web1", "1:9"))
    _scan(stores, "web2", _openssh("web2", "1:9"))
    impacts = ImpactAnalyzer(*stores).analyze()
    assert [(i.advisory_id, i.severity) for i in impacts] == [
        ("CVE-R", Severity.HIGH),
        (SSH_CVE, None),
        ("CVE-W", Severity.CRITICAL),
    ]


def test_malicious_packages_come_first(stores):
    """They have no fixed version, yet come before any fixable vulnerability (VUL-05)."""
    bad = Finding("web1", "MAL-2024-1", "npm", "evil", "1.0.0", FixStatus.NONE, None, "/srv")
    _scan(stores, "web1", _openssh("web1", "1:9.2p1-2"), replace(bad, malicious=True))
    _scan(stores, "web2", _openssh("web2", "1:9.2p1-2"))
    impacts = ImpactAnalyzer(*stores).analyze()
    assert [(i.advisory_id, i.malicious, i.fixable) for i in impacts] == [
        ("MAL-2024-1", True, False),
        (SSH_CVE, False, True),
    ]


def test_records_of_one_cve_are_one_vulnerability(stores):
    """Debian's and Ubuntu's records of a CVE go together. A record of several CVEs stays apart."""
    ubuntu = "Ubuntu:24.04:LTS"
    records = {
        (DEBIAN, "openssh"): [
            Advisory("DEBIAN-CVE-2024-6387", DEBIAN, "openssh", aliases=(SSH_CVE,)),
            Advisory("DSA-5724-1", DEBIAN, "openssh", aliases=(SSH_CVE, "CVE-2024-39894")),
        ],
        (ubuntu, "openssh"): [
            Advisory("UBUNTU-CVE-2024-6387", ubuntu, "openssh", aliases=(SSH_CVE,)),
        ],
    }
    advisories = create_autospec(AdvisoryStore, instance=True)
    advisories.find.side_effect = lambda ecosystem, package: records.get((ecosystem, package), [])

    def found(server, record, ecosystem):
        return Finding(server, record, ecosystem, "openssh", "1", FixStatus.AVAILABLE, "2")

    _scan(
        stores,
        "web1",
        found("web1", "DEBIAN-CVE-2024-6387", DEBIAN),
        found("web1", "DSA-5724-1", DEBIAN),
    )
    _scan(stores, "web2", found("web2", "DEBIAN-CVE-2024-6387", DEBIAN))
    _scan(stores, "web3", found("web3", "UBUNTU-CVE-2024-6387", ubuntu))
    impacts = _analyze(stores, advisories=advisories)
    # A kernel has thousands of records: each package's are read once, not for every finding.
    asked = [call.args for call in advisories.find.call_args_list]
    assert len(asked) == len(set(asked))
    assert sorted(impacts) == [SSH_CVE, "DSA-5724-1"]
    cve = impacts[SSH_CVE]
    assert cve.records == ("DEBIAN-CVE-2024-6387", "UBUNTU-CVE-2024-6387")
    assert [(s.server, s.advisory_id) for s in cve.servers] == [
        ("web1", "DEBIAN-CVE-2024-6387"),
        ("web2", "DEBIAN-CVE-2024-6387"),
        ("web3", "UBUNTU-CVE-2024-6387"),
    ]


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
    suppressions.with_lowered.side_effect = lambda report: report
    [impact] = _analyze(stores, suppressions).values()
    assert [(s.server, s.suppressed) for s in impact.servers] == [("web1", True), ("web2", False)]


@pytest.mark.parametrize(
    ("running", "installed", "newer"),
    [
        (RUNNING, ("6.1.0-18-amd64", "6.1.0-21-amd64"), ("6.1.0-21-amd64",)),
        (RUNNING, ("6.1.0-9-amd64", "6.1.0-18-amd64"), ()),
        (RUNNING, ("6.10.0-1-amd64",), ("6.10.0-1-amd64",)),
        # Red Hat keeps three kernels; the updated one that runs is the newest.
        (
            "4.18.0-305.3.1.el8_4.x86_64",
            ("4.18.0-240.el8.x86_64", "4.18.0-305.el8.x86_64", "4.18.0-305.3.1.el8_4.x86_64"),
            (),
        ),
        (
            "4.18.0-305.el8.x86_64",
            ("4.18.0-305.3.1.el8_4.x86_64",),
            ("4.18.0-305.3.1.el8_4.x86_64",),
        ),
        # Only kernels of the running one's kind: a reboot does not start a real-time kernel.
        (RUNNING, ("6.1.0-18-rt-amd64", "6.1.0-21-cloud-amd64"), ()),
        ("6.8.0-45-generic", ("6.8.0-45-generic", "6.8.0-49-generic"), ("6.8.0-49-generic",)),
        (
            "5.14.21-150500.55.39-default",
            ("5.14.21-150500.55.44-default",),
            ("5.14.21-150500.55.44-default",),
        ),
        ("6.6.31-0-lts", ("6.6.32-0-lts", "6.6.40-0-virt"), ("6.6.32-0-lts",)),
    ],
)
def test_kernel_releases_compare_like_the_package_managers(running, installed, newer):
    assert newer_kernels(running, installed) == newer
