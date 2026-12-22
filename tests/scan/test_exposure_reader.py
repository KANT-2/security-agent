"""#99: whether what a vulnerability is in runs on the server, told without a model."""

import asyncio
from datetime import UTC, datetime
from unittest.mock import create_autospec

import pytest

from agent.advisories import Advisory, AdvisoryMatcher, AdvisoryStore, KernelCveStore
from agent.packages import CONTAINER
from agent.results import (
    Exposure,
    ExposureKind,
    Finding,
    FixStatus,
    ServerReport,
    Status,
    exposure_totals,
    format_report,
)
from agent.scan import ExposureReader, ReportStore, build_alert
from agent.snapshots import Snapshot

AT = datetime(2026, 12, 22, 3, 0, tzinfo=UTC)
FACTS = {
    "kernel.modules": ("ext4", "sctp"),
    "kernel.modules_blocked": ("dccp",),
    "services.running": ("ssh",),
}
FILES = {
    "CVE-1": ("net/sctp/input.c",),
    "CVE-2": ("net/tipc/crypto.c",),
    "CVE-3": ("net/dccp/proto.c",),
    "CVE-4": ("net/ipv4/tcp_input.c",),
}


@pytest.fixture
def reader(tmp_path):
    kernel = KernelCveStore(tmp_path / "kernel.json")
    kernel.save(FILES, AT)
    store = AdvisoryStore(tmp_path / "advisories.db")

    async def records():
        for name, *cves in (
            ("DEBIAN-CVE-1", "CVE-1"),
            ("DEBIAN-CVE-2", "CVE-2"),
            ("DSA-1", "CVE-1", "CVE-4"),
            ("DSA-2", "CVE-2", "CVE-3", "DEBIAN-CVE-2"),
            ("DSA-3", "CVE-2", "CVE-4"),
            ("DSA-4", "CVE-2", "CVE-9"),
            ("DSA-5",),
        ):
            yield Advisory(name, "Debian:12", "linux", aliases=tuple(cves))

    asyncio.run(store.replace("Debian:12", records(), AT))
    return ExposureReader(AdvisoryMatcher(store), kernel)


def finding(advisory_id, package="linux", ecosystem="Debian:12", **more):
    return Finding("web1", advisory_id, ecosystem, package, "1", FixStatus.NONE, **more)


def read(reader, found, facts=FACTS):
    report = reader.read(ServerReport("web1", (found,)), Snapshot("web1", AT, facts=facts))
    assert report.status is Status.VULNERABLE
    return report.findings[0].exposure


LOADED, NOT_LOADED, BLOCKED, RUNNING, STOPPED = ExposureKind


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        ("DEBIAN-CVE-1", Exposure(LOADED, ("sctp",))),
        ("DEBIAN-CVE-2", Exposure(NOT_LOADED, ("tipc",))),
        ("CVE-3", Exposure(BLOCKED, ("dccp",))),
        # In the kernel itself, and one no record tells of.
        ("CVE-4", None),
        ("CVE-9", None),
        # One of several is enough to be in use, and all are needed not to be.
        ("DSA-1", Exposure(LOADED, ("sctp",))),
        ("DSA-2", Exposure(NOT_LOADED, ("dccp", "tipc"))),
        ("DSA-3", None),
        ("DSA-4", None),
        ("DSA-5", None),
    ],
)
def test_a_kernel_cve_is_told_by_its_modules(reader, record, expected):
    assert read(reader, finding(record)) == expected


def test_nothing_is_said_without_the_facts_or_the_records(reader, tmp_path):
    """CHK-04: not knowing is never told as not in use."""
    assert read(reader, finding("DEBIAN-CVE-2"), {}) is None
    assert read(reader, finding("X", "nginx"), {}) is None
    without = ExposureReader(reader.matcher, KernelCveStore(tmp_path / "none.json"))
    assert read(without, finding("DEBIAN-CVE-2")) is None
    blocked_unknown = {"kernel.modules": ()}
    assert read(reader, finding("CVE-3"), blocked_unknown) == Exposure(NOT_LOADED, ("dccp",))


def test_a_server_program_is_told_by_its_services(reader):
    assert read(reader, finding("X", "openssh")) == Exposure(RUNNING, ("ssh",))
    assert read(reader, finding("X", "nginx")) == Exposure(STOPPED, ("nginx",))
    assert read(reader, finding("X", "openssl")) is None
    # NVD's packages too, but not a program installed by hand, a library or what a container has.
    assert read(reader, finding("CVE-7", "nginx", "NVD")) == Exposure(STOPPED, ("nginx",))
    assert read(reader, finding("CVE-7", "nginx", "NVD", location="/opt/nginx")) is None
    assert read(reader, finding("X", "nginx", location=f"{CONTAINER}web")) is None
    assert read(reader, finding("X", "linux", location=f"{CONTAINER}web")) is None
    assert read(reader, finding("MAL-1", "nginx", malicious=True)) is None


def test_a_container_or_nvd_kernel_is_never_asked_of_the_matcher(reader):
    reader.matcher = create_autospec(AdvisoryMatcher, instance=True)
    read(reader, finding("X", "openssl"))
    reader.matcher.cves.assert_called_once_with([])


def report(*exposures):
    return ServerReport(
        "web1",
        tuple(finding(f"CVE-{n}", exposure=each) for n, each in enumerate(exposures)),
        collected_at=AT,
    )


def test_reports_group_by_it_and_alerts_name_it():
    many = Exposure(NOT_LOADED, ("a", "b", "c", "d"))
    told = report(many, None, Exposure(LOADED, ("sctp",)))
    text = format_report(told)
    lines = [line.strip() for line in text.splitlines() if "no fix yet" in line]
    assert lines == [
        "no fix yet, in a module or service that runs: CVE-2",
        "no fix yet: CVE-1",
        "no fix yet, in a module or service that does not run now: CVE-0",
    ]
    alert = build_alert([told]).body
    assert "in use: 1, not in use now: 1, not known: 1" in alert
    assert "(CVE-0, module a, b, c and 1 more not loaded), no fix yet" in alert
    assert alert.index("(CVE-2,") < alert.index("(CVE-1)") < alert.index("(CVE-0,")
    assert exposure_totals(report(None).findings) == []


def test_it_is_kept_with_the_finding(database, empty_database):
    from pathlib import Path

    from agent.servers import Server, ServerStore

    ServerStore(database).add(Server("web1", "web1.internal", "scan", Path("/k"), "ssh-ed25519 A"))
    reports = ReportStore(database)
    kept = [Exposure(LOADED, ("sctp",)), Exposure(STOPPED, ("ssh", "sshd")), None]
    for exposure in kept:
        reports.save(report(exposure))
        assert [each.finding.exposure for each in reports.open_findings("web1")] == [exposure]
