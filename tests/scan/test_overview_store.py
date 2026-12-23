"""WEB-01: where all servers stand and what to fix first, counted by code from stored results."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from agent.results import (
    CheckResult,
    Exposure,
    ExposureKind,
    Finding,
    FixStatus,
    ServerReport,
    Severity,
    Status,
    Unknown,
    UnknownReason,
)
from agent.scan import OverviewStore, ReportStore, SuppressionStore, SuppressionTarget
from agent.servers import Server, ServerStore
from agent.users import UserStore

LATER = datetime.now(UTC) + timedelta(days=30)
LOW, MEDIUM, HIGH, CRITICAL = Severity
RUNS = Exposure(ExposureKind.SERVICE_RUNNING, ("ssh",))
STOPPED = Exposure(ExposureKind.SERVICE_STOPPED, ("ssh",))


@pytest.fixture
def admin(database, empty_database):
    servers = ServerStore(database)
    for name in ("db1", "new", "web1"):
        servers.add(Server(name, f"{name}.internal", "scan", Path("/key"), "ssh-ed25519 A"))
    return UserStore(database).create_admin("admin").id


@pytest.fixture
def suppressions(database, admin):
    return SuppressionStore(database)


@pytest.fixture
def overview(database, suppressions):
    return OverviewStore(database, ReportStore(database), suppressions)


def finding(server, advisory_id, package, severity=None, fixed=True, **more):
    fix = FixStatus.AVAILABLE if fixed else FixStatus.NONE
    more = {"ecosystem": "Debian:12"} | more
    return Finding(server, advisory_id, package=package, version="1", fix=fix,
                   fixed_version="2" if fixed else None, severity=severity, **more)  # fmt: skip


def save(database, server, *found, checks=(), unknowns=()):
    report = ServerReport(server, found, checks, unknowns, datetime.now(UTC))
    ReportStore(database).save(report)


def standing(overview, name):
    return next(s for s in overview.servers() if s.server == name)


def order(overview, exploited=()):
    return [(p.package, p.family) for p in overview.packages(exploited)]


def test_every_server_is_told_and_one_never_judged_is_not_told_as_safe(database, overview):
    """CHK-04"""
    save(
        database,
        "web1",
        finding("web1", "DEBIAN-CVE-2026-1", "openssl", MEDIUM),
        finding("web1", "DEBIAN-CVE-2026-2", "openssl", HIGH),
        finding("web1", "DEBIAN-CVE-2026-3", "curl", LOW, fixed=False),
        checks=(
            CheckResult("web1", "ports", Status.VULNERABLE, version=1),
            CheckResult("web1", "users", Status.OK, version=1),
        ),
        unknowns=(Unknown("containers", UnknownReason.ROOT_REQUIRED),),
    )
    save(database, "db1", unknowns=(Unknown("packages", UnknownReason.CONNECTION_FAILED),))
    assert [s.server for s in overview.servers()] == ["db1", "new", "web1"]
    web1, db1, new = (standing(overview, name) for name in ("web1", "db1", "new"))
    # Two packages and one check: a package counts once however many vulnerabilities it has.
    assert (web1.to_fix, web1.severity, web1.unknowns, web1.unreachable) == (3, HIGH, 1, False)
    assert (db1.to_fix, db1.unknowns, db1.unreachable) == (0, 1, True)
    assert new.judged_at is None and web1.judged_at is not None


def test_what_to_fix_first_is_exploited_then_severe_then_running_then_on_more(database, overview):
    save(
        database,
        "web1",
        finding("web1", "DEBIAN-CVE-2026-1", "a-low-exploited", LOW),
        finding("web1", "DEBIAN-CVE-2026-2", "b-critical", CRITICAL),
        finding("web1", "DEBIAN-CVE-2026-3", "c-high-stopped", HIGH, exposure=STOPPED),
        finding("web1", "DEBIAN-CVE-2026-4", "d-high-runs", HIGH, exposure=RUNS),
        finding("web1", "DEBIAN-CVE-2026-5", "e-high-on-two", HIGH),
        finding("web1", "DEBIAN-CVE-2026-6", "f-critical-no-fix", CRITICAL, fixed=False),
        finding("web1", "MAL-2026-1", "g-malicious", ecosystem="npm", malicious=True),
    )
    save(database, "db1", finding("db1", "DEBIAN-CVE-2026-5", "e-high-on-two", HIGH))
    assert [name for name, _ in order(overview, {"CVE-2026-1"})] == [
        "g-malicious",
        "a-low-exploited",
        "b-critical",
        "d-high-runs",
        "e-high-on-two",
        "c-high-stopped",
        "f-critical-no-fix",
    ]
    by_name = {p.package: p for p in overview.packages({"CVE-2026-1"})}
    assert by_name["a-low-exploited"].exploited and not by_name["b-critical"].exploited
    assert by_name["d-high-runs"].running and not by_name["c-high-stopped"].running
    assert by_name["e-high-on-two"].servers == 2


def test_kernels_are_one_and_a_language_package_is_apart_from_the_distributions(database, overview):
    save(
        database,
        "web1",
        finding("web1", "DEBIAN-CVE-2026-1", "linux", HIGH),
        finding("web1", "DEBIAN-CVE-2026-2", "linux", MEDIUM, fixed=False),
        finding("web1", "DEBIAN-CVE-2026-3", "redis", LOW),
        finding("web1", "GHSA-1", "redis", LOW, ecosystem="PyPI"),
    )
    save(database, "db1", finding("db1", "RHSA-1", "kernel", HIGH, ecosystem="Red Hat:9"))
    assert order(overview) == [("kernel", ""), ("redis", ""), ("redis", "PyPI")]
    [kernel, *_] = overview.packages()
    assert (kernel.servers, kernel.vulnerabilities) == (2, 2)
    places = overview.places("kernel", "")
    assert [(p.server, p.advisory_id) for p in places] == [
        ("db1", "RHSA-1"),
        ("web1", "DEBIAN-CVE-2026-1"),
    ]
    assert [p.advisory_id for p in overview.places("redis", "PyPI")] == ["GHSA-1"]
    assert overview.places("samba", "") == []


def test_the_records_of_one_cve_are_one_vulnerability(database, overview, suppressions, admin):
    """Records whose ids do not say which CVE they are of are told by the vulnerability data."""
    pypi = {"ecosystem": "PyPI"}
    save(
        database,
        "web1",
        finding("web1", "GHSA-1", "jinja2", HIGH, **pypi),
        finding("web1", "PYSEC-1", "jinja2", **pypi),
        finding("web1", "GHSA-2", "jinja2", LOW, **pypi),
        finding("web1", "GHSA-several", "jinja2", LOW, **pypi),
        finding("web1", "DEBIAN-CVE-2024-6387", "openssh", HIGH),
        finding("web1", "DSA-5724-1", "openssh"),
    )
    cves = {
        "GHSA-1": "CVE-2019-10906",
        "PYSEC-1": "CVE-2019-10906",
        "GHSA-2": "CVE-2024-22195",
        "DSA-5724-1": "CVE-2024-6387",
    }
    asked = []

    def told(records):
        asked.append(sorted(records))
        return {record: cves[record] for record in records if record in cves}

    by_cve = overview.by_cve(told)
    counted = {p.package: p.vulnerabilities for p in by_cve.packages()}
    assert counted == {"jinja2": 3, "openssh": 1}
    # A record whose id has the CVE is not asked about: a kernel has thousands of them.
    assert asked == [["DSA-5724-1", "GHSA-1", "GHSA-2", "GHSA-several", "PYSEC-1"]]
    [place] = by_cve.places("jinja2", "PyPI")
    assert (place.vulnerabilities, place.advisory_id) == (3, "GHSA-1")
    # The list of exploited vulnerabilities names CVEs, so a GHSA is found in it by its CVE.
    exploited = {p.package for p in by_cve.packages({"CVE-2024-22195"}) if p.exploited}
    assert exploited == {"jinja2"}
    # One of two records suppressed: the vulnerability is still open (AGT-04).
    suppressions.suppress(SuppressionTarget.ADVISORY, "GHSA-1", "why", LATER, ["web1"], actor=admin)
    assert {p.package: p.vulnerabilities for p in by_cve.packages()} == counted
    # Without the data every record counts, as nothing says they are the same.
    assert {p.package: p.vulnerabilities for p in overview.packages()} == {
        "jinja2": 3,
        "openssh": 2,
    }


def test_decisions_of_administrators_count(database, overview, suppressions, admin):
    """AGT-04: what is suppressed is left out there, and a lowered severity counts as lowered."""
    for name in ("db1", "web1"):
        save(
            database,
            name,
            finding(name, "DEBIAN-CVE-2026-1", "openssl", CRITICAL),
            checks=(CheckResult(name, "ports", Status.VULNERABLE, version=1),),
        )
    advisory, check = SuppressionTarget.ADVISORY, SuppressionTarget.CHECK
    suppressions.suppress(advisory, "DEBIAN-CVE-2026-1", "why", LATER, ["db1"], actor=admin)
    suppressions.suppress(check, "ports", "why", LATER, ["db1"], actor=admin)
    assert (standing(overview, "db1").to_fix, standing(overview, "db1").severity) == (0, None)
    assert standing(overview, "web1").to_fix == 2
    assert [p.servers for p in overview.packages()] == [1]

    suppressions.lower(
        "DEBIAN-CVE-2026-1", LOW, HIGH, "not this rating", LATER, ["web1"], actor=admin
    )
    assert standing(overview, "web1").severity == CRITICAL
    made = suppressions.lower(
        "DEBIAN-CVE-2026-1", MEDIUM, CRITICAL, "internal", LATER, ["web1"], actor=admin
    )
    assert standing(overview, "web1").severity == MEDIUM
    assert overview.packages()[0].severity == MEDIUM
    suppressions.revoke(made.id, actor=admin)
    assert standing(overview, "web1").severity == CRITICAL
