"""Packages of other repositories matched against NVD by the reviewed table (#108)."""

import asyncio
import gzip
import json
from datetime import UTC, datetime

import pytest

from agent.advisories import (
    NVD,
    PRODUCTS,
    AdvisoryError,
    AdvisoryMatcher,
    AdvisoryStore,
    AdvisoryUpdater,
    NvdMatcher,
    NvdStore,
    OsvClient,
    nvd_product,
)
from agent.advisories.nvd_feed_file import NvdFeedFile
from agent.advisories.nvd_matcher import (
    MOST_PACKAGES,
    NOT_DOWNLOADED,
    OTHER_PRODUCT,
    TOO_MANY,
    UNCOMPARABLE,
    UNCOMPARABLE_RANGE,
)
from agent.advisories.nvd_version import compare, upstream_version
from agent.packages import PROGRAM, UNMANAGED, Inventory, OutsidePackage, Package
from agent.results import FixStatus, Status, Unknown, UnknownReason, format_report
from agent.scan.scanner import _ecosystems
from agent.snapshots import Snapshot

NOW = datetime(2026, 12, 21, 9, tzinfo=UTC)
NGINX_CPE = "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"
NGINX = OutsidePackage("dpkg", "nginx", "1.26.1-1~bookworm", "nginx")
DOCKER = OutsidePackage("dpkg", "docker-ce", "5:24.0.7-1~debian.12~bookworm", "Docker")
NOT_COVERED = (
    Unknown("packages from Docker", UnknownReason.NOT_COVERED, "containerd.io, docker-ce, tini"),
    Unknown("packages from nginx", UnknownReason.NOT_COVERED, "nginx"),
)


def _match(criteria=NGINX_CPE, vulnerable=True, **bounds):
    names = {
        "start_including": "versionStartIncluding",
        "start_excluding": "versionStartExcluding",
        "end_including": "versionEndIncluding",
        "end_excluding": "versionEndExcluding",
    }
    return {"vulnerable": vulnerable, "criteria": criteria} | {
        names[key]: value for key, value in bounds.items()
    }


def _node(*matches, operator="OR"):
    return {"operator": operator, "negate": False, "cpeMatch": list(matches)}


def _cve(cve_id, *configurations):
    return {
        "cve": {
            "id": cve_id,
            "published": "2026-12-01T00:00:00.000",
            "lastModified": "2026-12-01T00:00:00.000",
            "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "en", "value": "A flaw."}],
            "configurations": list(configurations),
        }
    }


def _one(*matches, operator="OR"):
    """A configuration of one node."""
    return {"nodes": [_node(*matches, operator=operator)]}


def _running_on(product, condition):
    """A product that is affected only when it runs on or with another."""
    return {"operator": "AND", "nodes": [_node(product), _node(condition)]}


@pytest.fixture
def nvd(tmp_path):
    """An NvdStore that holds the records it is given, as a download would leave them."""
    store = NvdStore(tmp_path / "nvd.db")

    def keep(*cves):
        path = tmp_path / "nvdcve-2.0-2026.json.gz"
        path.write_bytes(gzip.compress(json.dumps({"vulnerabilities": list(cves)}).encode()))
        store.write([NvdFeedFile("2026", "0" * 64, path)], NOW, wipe=False)
        return store

    return keep


def _report(store, *packages, not_covered=NOT_COVERED):
    matcher = AdvisoryMatcher(
        AdvisoryStore(store.path.with_name("advisories.db")), NvdMatcher(store)
    )
    return matcher.match("web1", Inventory((), not_covered, None, packages))


def test_package_of_a_repository_the_table_names_is_matched_against_nvd(nvd):
    """The finding names NVD, the CVE, and the package as the server has it. It leaves Not checked."""
    store = nvd(
        _cve("CVE-2026-0001", _one(_match(start_including="1.25.0", end_excluding="1.26.2")))
    )
    report = _report(store, NGINX, DOCKER)
    [finding] = report.findings
    assert (finding.advisory_id, finding.ecosystem, finding.package, finding.version) == (
        "CVE-2026-0001",
        NVD,
        "nginx",
        "1.26.1-1~bookworm",
    )
    # Fixed upstream in the first version past the range (decision 5).
    assert (finding.fix, finding.fixed_version) == (FixStatus.UPSTREAM, "1.26.2")
    assert report.status is Status.VULNERABLE
    assert report.nvd_checked == (
        "docker-ce 5:24.0.7-1~debian.12~bookworm",
        "nginx 1.26.1-1~bookworm",
    )
    # docker-ce leaves Docker's entry; tini, which the table does not name, stays.
    assert report.not_covered == (
        Unknown("packages from Docker", UnknownReason.NOT_COVERED, "containerd.io, tini"),
    )


def test_a_program_installed_by_hand_is_matched_and_told_with_its_place(nvd):
    """#199: by the version its own file states. It leaves Not checked with the folder of its name,
    while one inside another application leaves that application there."""
    store = nvd(
        _cve("CVE-2026-0001", _one(_match(start_including="1.23.0", end_excluding="1.26.2")))
    )
    names = "/opt/nginx-1.24.0, /opt/shop, /usr/local/bin/nginx, /usr/local/bin/tool"
    report = _report(
        store,
        OutsidePackage(PROGRAM, "nginx", "1.24.0", "/opt/nginx-1.24.0/sbin/nginx"),
        OutsidePackage(PROGRAM, "nginx", "1.26.2", "/usr/local/bin/nginx"),
        OutsidePackage(PROGRAM, "nginx", "1.26.3", "/opt/shop/bin/nginx"),
        not_covered=(Unknown(UNMANAGED, UnknownReason.NOT_COVERED, names),),
    )
    [finding] = report.findings
    assert (finding.version, finding.fixed_version) == ("1.24.0", "1.26.2")
    assert finding.location == "/opt/nginx-1.24.0/sbin/nginx"
    assert report.not_covered == (
        Unknown(UNMANAGED, UnknownReason.NOT_COVERED, "/opt/shop, /usr/local/bin/tool"),
    )


def test_fixed_version_is_clean_and_the_report_says_what_nvd_misses(nvd):
    store = nvd(_cve("CVE-2026-0001", _one(_match(end_excluding="1.26.1"))))
    report = _report(store, NGINX)
    assert report.findings == ()
    assert report.status is Status.OK
    text = format_report(report)
    assert "Checked against NVD: nginx 1.26.1-1~bookworm" in text
    assert "CVEs that NVD gives no product data for are not found." in text


def test_same_name_from_a_repository_the_table_does_not_name_stays_not_checked(nvd):
    """A PPA may backport fixes, so NVD's ranges would give false alarms."""
    store = nvd(_cve("CVE-2026-0001", _one(_match(end_excluding="1.26.2"))))
    ppa = OutsidePackage("dpkg", "nginx", "1.26.1-1ppa1", "LP-PPA-ondrej-nginx")
    not_covered = (
        Unknown("packages from LP-PPA-ondrej-nginx", UnknownReason.NOT_COVERED, "nginx"),
    )
    report = _report(store, ppa, not_covered=not_covered)
    assert (report.findings, report.nvd_checked, report.not_covered) == ((), (), not_covered)


def test_every_version_without_a_range_is_affected_with_no_fix(nvd):
    """Decision 4a: NVD gives no range, so every version is taken as affected."""
    store = nvd(_cve("CVE-2026-0001", _one(_match())))
    [finding] = _report(store, NGINX).findings
    assert (finding.fix, finding.fixed_version) == (FixStatus.NO_RANGE, None)
    assert "NVD gives no version range" in format_report(_report(store, NGINX))


def test_listed_version_alone_is_affected_with_no_known_fix(nvd):
    store = nvd(
        _cve("CVE-2026-0001", _one(_match("cpe:2.3:a:f5:nginx:1.26.1:*:*:*:*:*:*:*"))),
        _cve("CVE-2026-0002", _one(_match("cpe:2.3:a:f5:nginx:1.26.0:*:*:*:*:*:*:*"))),
    )
    [finding] = _report(store, NGINX).findings
    assert (finding.advisory_id, finding.fix) == ("CVE-2026-0001", FixStatus.NONE)


@pytest.mark.parametrize(
    ("condition", "affected"),
    [
        ("cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*", True),
        ("cpe:2.3:o:debian:debian_linux:12.0:*:*:*:*:*:*:*", True),
        ("cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*", False),
        ("cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*", False),
    ],
)
def test_condition_on_an_operating_system_holds_only_for_linux(nvd, condition, affected):
    record = _cve(
        "CVE-2026-0001",
        _running_on(_match(end_excluding="1.26.2"), _match(condition, vulnerable=False)),
    )
    report = _report(nvd(record), NGINX)
    assert bool(report.findings) is affected
    assert report.unknowns == ()


def test_condition_on_another_product_is_unknown(nvd):
    """Decision 4b: what else runs on the server is not checked (CHK-04)."""
    record = _cve(
        "CVE-2026-0001",
        _running_on(
            _match(end_excluding="1.26.2"),
            _match("cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", vulnerable=False),
        ),
    )
    report = _report(nvd(record), NGINX)
    assert report.findings == ()
    assert report.unknowns == (
        Unknown(
            "NVD nginx 1.26.1-1~bookworm",
            UnknownReason.INCOMPLETE,
            f"{OTHER_PRODUCT}: CVE-2026-0001",
        ),
    )
    assert report.status is Status.UNKNOWN


def test_another_configuration_that_holds_decides_without_the_open_one(nvd):
    record = _cve(
        "CVE-2026-0001",
        _running_on(
            _match(end_excluding="1.26.2"),
            _match("cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", vulnerable=False),
        ),
        _one(_match(end_excluding="1.26.2")),
    )
    report = _report(nvd(record), NGINX)
    assert [f.advisory_id for f in report.findings] == ["CVE-2026-0001"]
    assert report.unknowns == ()


def test_condition_on_another_product_does_not_matter_when_the_version_is_not_affected(nvd):
    record = _cve(
        "CVE-2026-0001",
        _running_on(
            _match(end_excluding="1.26.0"),
            _match("cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", vulnerable=False),
        ),
    )
    report = _report(nvd(record), NGINX)
    assert (report.findings, report.unknowns) == ((), ())


def test_another_products_vulnerability_in_the_same_record_is_not_about_the_package(nvd):
    record = _cve(
        "CVE-2026-0001",
        _one(_match("cpe:2.3:a:f5:nginx_plus:*:*:*:*:*:*:*:*"), _match(end_excluding="1.26.0")),
    )
    report = _report(nvd(record), NGINX)
    assert (report.findings, report.unknowns) == ((), ())


@pytest.mark.parametrize("vulnerable", [True, False])
@pytest.mark.parametrize("nodes", [1, 2])
def test_record_that_needs_another_product_is_open_even_if_that_is_vulnerable_too(
    nvd, vulnerable, nodes
):
    """CHK-04: only both together are affected, and the other product is not checked."""
    package = _match(end_excluding="1.26.2")
    other = _match("cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", vulnerable=vulnerable)
    needs_both = _one(package, other, operator="AND") if nodes == 1 else _running_on(package, other)
    report = _report(nvd(_cve("CVE-2026-0001", needs_both)), NGINX)
    assert report.findings == ()
    assert [u.detail for u in report.unknowns] == [f"{OTHER_PRODUCT}: CVE-2026-0001"]


def test_another_product_beside_a_range_that_cannot_be_compared_is_not_the_reason(nvd):
    record = _cve(
        "CVE-2026-0001",
        _one(_match("cpe:2.3:a:php:php:*:*:*:*:*:*:*:*"), _match(end_excluding="1.26.rc1")),
    )
    [unknown] = _report(nvd(record), NGINX).unknowns
    assert unknown.detail == f"{UNCOMPARABLE_RANGE}: CVE-2026-0001"


def test_record_of_a_version_before_the_release_is_not_about_the_release(nvd):
    """NVD lists 1.26.1:rc1 for a flaw the release does not have. `-` is the release itself."""
    store = nvd(
        _cve("CVE-2026-0001", _one(_match("cpe:2.3:a:f5:nginx:1.26.1:rc1:*:*:*:*:*:*"))),
        _cve("CVE-2026-0002", _one(_match("cpe:2.3:a:f5:nginx:1.26.1:-:*:*:*:*:*:*"))),
    )
    report = _report(store, NGINX)
    assert [f.advisory_id for f in report.findings] == ["CVE-2026-0002"]
    assert report.unknowns == ()


@pytest.mark.parametrize("version", ["*", "1.26.1"])
def test_build_for_another_operating_system_is_not_about_a_linux_server(nvd, version):
    windows = _match(f"cpe:2.3:a:f5:nginx:{version}:*:*:*:*:windows:*:*")
    linux = _match(f"cpe:2.3:a:f5:nginx:{version}:*:*:*:*:linux:*:*")
    report = _report(
        nvd(_cve("CVE-2026-0001", _one(windows)), _cve("CVE-2026-0002", _one(linux))), NGINX
    )
    assert [f.advisory_id for f in report.findings] == ["CVE-2026-0002"]
    assert report.unknowns == ()


def test_installed_version_before_the_release_is_unknown(nvd):
    """CHK-04: 1.26.2~rc1 taken as 1.26.2 would pass for the version with the fix."""
    store = nvd(_cve("CVE-2026-0001", _one(_match(end_excluding="1.26.2"))))
    early = OutsidePackage("dpkg", "nginx", "1.26.2~rc1-1~bookworm", "nginx")
    report = _report(store, early)
    assert report.findings == ()
    assert [u.detail for u in report.unknowns] == [UNCOMPARABLE]


def test_a_server_that_names_a_program_over_and_over_does_not_hold_up_the_scan(nvd):
    """SEC-06: each version is compared with every record, so only so many are."""
    store = nvd(_cve("CVE-2026-0001", _one(_match(end_excluding="2.0"))))
    named = [
        OutsidePackage("dpkg", "nginx", f"1.0.{n}-1", "nginx") for n in range(MOST_PACKAGES + 1)
    ]
    report = _report(store, *named)
    assert len(report.findings) == len(report.nvd_checked) == MOST_PACKAGES
    assert report.unknowns == (Unknown("NVD packages", UnknownReason.INCOMPLETE, TOO_MANY),)


def test_range_that_cannot_be_compared_is_unknown(nvd):
    store = nvd(_cve("CVE-2026-0001", _one(_match(end_excluding="1.26.rc1"))))
    report = _report(store, NGINX)
    assert report.unknowns == (
        Unknown(
            "NVD nginx 1.26.1-1~bookworm",
            UnknownReason.INCOMPLETE,
            f"{UNCOMPARABLE_RANGE}: CVE-2026-0001",
        ),
    )


def test_installed_version_that_cannot_be_read_is_unknown(nvd):
    store = nvd(_cve("CVE-2026-0001", _one(_match(end_excluding="1.26.2"))))
    odd = OutsidePackage("dpkg", "nginx", "mainline-1", "nginx")
    [unknown] = _report(store, odd).unknowns
    assert (unknown.reason, unknown.detail) == (UnknownReason.INCOMPLETE, UNCOMPARABLE)


def test_other_naming_schemes_and_versionless_records_do_not_cover_a_version(nvd):
    """NGINX Plus releases r22 to r27 share f5:nginx, and `-` is a distribution's packaging bug."""
    store = nvd(
        _cve("CVE-2026-0001", _one(_match(start_including="r22", end_excluding="r27"))),
        _cve("CVE-2026-0002", _one(_match("cpe:2.3:a:f5:nginx:-:*:*:*:*:*:*:*"))),
        _cve("CVE-2026-0003", _one(_match("cpe:2.3:a:f5:nginx:r1:*:*:*:*:*:*:*"))),
    )
    report = _report(store, NGINX)
    assert (report.findings, report.unknowns) == ((), ())


def test_records_under_every_name_of_a_product_are_matched_once(nvd):
    """Docker Engine is docker:docker or mobyproject:moby; one record naming both is one finding."""
    store = nvd(
        _cve(
            "CVE-2026-0001",
            _one(
                _match("cpe:2.3:a:docker:docker:*:*:*:*:*:*:*:*", end_excluding="25.0.0"),
                _match("cpe:2.3:a:mobyproject:moby:*:*:*:*:*:*:*:*", end_excluding="25.0.0"),
            ),
        ),
        _cve(
            "CVE-2026-0002",
            _one(_match("cpe:2.3:a:mobyproject:moby:*:*:*:*:*:*:*:*", end_excluding="24.0.9")),
        ),
    )
    findings = _report(store, DOCKER).findings
    assert [(f.advisory_id, f.fixed_version) for f in findings] == [
        ("CVE-2026-0001", "25.0.0"),
        ("CVE-2026-0002", "24.0.9"),
    ]


def test_without_nvd_data_the_mapped_packages_are_unknown(tmp_path):
    """CHK-04: a package the table maps was not checked, so it is not left clean."""
    store = NvdStore(tmp_path / "nvd.db")
    report = _report(store, NGINX)
    assert report.unknowns == (
        Unknown("NVD nginx 1.26.1-1~bookworm", UnknownReason.NO_ADVISORY_DATA, NOT_DOWNLOADED),
    )
    assert report.status is Status.UNKNOWN


def test_without_an_nvd_matcher_everything_stays_not_checked(tmp_path):
    matcher = AdvisoryMatcher(AdvisoryStore(tmp_path / "advisories.db"))
    report = matcher.match("web1", Inventory((), NOT_COVERED, None, (NGINX,)))
    assert (report.findings, report.not_covered, report.nvd_checked) == ((), NOT_COVERED, ())


@pytest.mark.parametrize(
    ("package", "products"),
    [
        (NGINX, [("f5", "nginx"), ("f5", "nginx_open_source"), ("nginx", "nginx")]),
        (
            OutsidePackage(
                "rpm", "nginx", "1.26.1-1.el9.ngx", "NGINX Packaging <nginx-packaging@f5.com>"
            ),
            None,
        ),
        (OutsidePackage("dpkg", "postgresql-16", "16.4-1.pgdg120+1", "apt.postgresql.org"), None),
        (
            OutsidePackage(
                "rpm",
                "postgresql16-server",
                "16.4-1PGDG.rhel9",
                "PostgreSQL Global Development Group",
            ),
            None,
        ),
        (OutsidePackage("dpkg", "mariadb-server", "1:11.4.3+maria~deb12", "MariaDB"), None),
        (
            OutsidePackage(
                "rpm", "mysql-community-server", "8.4.3-1.el9", "Oracle and/or its affiliates"
            ),
            None,
        ),
        (
            OutsidePackage("dpkg", "redis-server", "6:7.4.1-1rl1~bookworm1", "packages.redis.io"),
            None,
        ),
        (OutsidePackage("rpm", "containerd.io", "1.6.26-3.1.el9", "no vendor"), None),
    ],
)
def test_the_table_maps_the_program_of_each_first_repository(package, products):
    product = nvd_product(package)
    assert product is not None
    if products is not None:
        assert list(product.cpes) == products


@pytest.mark.parametrize(
    "package",
    [
        # Libraries and plugins of a mapped program give no finding of their own.
        OutsidePackage("dpkg", "postgresql-client-16", "16.4-1.pgdg120+1", "apt.postgresql.org"),
        OutsidePackage("dpkg", "nginx-module-njs", "1.26.1+0.8.4-1~bookworm", "nginx"),
        OutsidePackage(
            "rpm", "postgresql16-libs", "16.4-1PGDG.rhel9", "PostgreSQL Global Development Group"
        ),
        # A self-built nginx.
        OutsidePackage("rpm", "nginx", "1.26.1-1", "no vendor"),
    ],
)
def test_libraries_plugins_and_other_builds_are_not_mapped(package):
    assert nvd_product(package) is None


def test_every_row_names_products_and_origins():
    for product in PRODUCTS:
        assert product.manager in ("dpkg", "rpm", PROGRAM)
        # Only a program installed by hand has no repository.
        assert product.cpes and bool(product.origins) == (product.manager != PROGRAM)


@pytest.mark.parametrize(
    ("version", "upstream"),
    [
        ("1:1.26.2-1~bookworm", "1.26.2"),
        ("16.4-1.pgdg120+1", "16.4"),
        ("5:27.3.1-1~debian.12~bookworm", "27.3.1"),
        ("1:11.4.3+maria~deb12", "11.4.3"),
        ("6:7.4.1-1rl1~bookworm1", "7.4.1"),
        ("3:29.9.3-1.el9", "29.9.3"),
        ("16.0-1PGDG.rhel9", "16.0"),
        # Not versions before the release: a codename, and docker-ce's versions up to 19.03.
        ("1:10.4.8+maria~precise", "10.4.8"),
        ("18.06.1~ce~3-0~debian", "18.06.1"),
        ("5:19.03.15~3-0~debian-buster", "19.03.15"),
    ],
)
def test_upstream_version_drops_the_epoch_and_what_the_repository_adds(version, upstream):
    assert upstream_version(version) == upstream


@pytest.mark.parametrize(
    "version", ["17~rc1-1.pgdg120+1", "5:28.0.0~rc.1-1~debian.12~bookworm", "17beta1-1PGDG.rhel9"]
)
def test_version_before_the_release_has_no_upstream_version_to_compare(version):
    with pytest.raises(ValueError):
        upstream_version(version)


@pytest.mark.parametrize(
    ("left", "right", "order"),
    [("1.25.10", "1.25.3", 1), ("16", "16.0", 0), ("2.0", "1.9.9", 1), ("1.0-rc1", "1.0-rc2", -1)],
)
def test_versions_compare_numbers_as_numbers(left, right, order):
    assert compare(left, right) == order


def test_number_against_text_cannot_be_compared():
    with pytest.raises(ValueError):
        compare("1.0.1", "1.0.rc1")


def _snapshot(*outside):
    return Snapshot(
        "web1",
        NOW,
        None,
        Inventory((Package("Debian:12", "openssl", "3.0.11-1"),), outside=outside),
    )


def test_a_scan_asks_for_nvd_only_when_a_server_has_a_mapped_package():
    """Nobody downloads NVD's 266MB for software the table does not map."""
    tini = OutsidePackage("dpkg", "tini", "0.19.0-1", "Docker")
    assert _ecosystems([_snapshot(tini)]) == {"Debian:12"}
    assert _ecosystems([_snapshot(tini), _snapshot(NGINX)]) == {"Debian:12", NVD}


class _Nvd:
    def __init__(self, error=None):
        self.error = error
        self.updates = 0

    async def update(self):
        self.updates += 1
        if self.error:
            raise self.error


def test_updater_brings_nvd_up_to_date_when_asked_for(tmp_path):
    nvd = _Nvd()
    updater = AdvisoryUpdater(OsvClient(), AdvisoryStore(tmp_path / "advisories.db"), nvd)
    asyncio.run(updater.update([NVD]))
    asyncio.run(updater.update([]))
    assert nvd.updates == 1


def test_failed_nvd_download_is_reported_like_osv(tmp_path):
    """The scan then marks its reports `advisories outdated`, as for OSV (CHK-04)."""
    nvd = _Nvd(AdvisoryError("Could not download the NVD modified data (ConnectError)"))
    updater = AdvisoryUpdater(OsvClient(), AdvisoryStore(tmp_path / "advisories.db"), nvd)
    with pytest.raises(AdvisoryError, match="NVD modified"):
        asyncio.run(updater.update([NVD]))


def test_cves_found_by_nvd_are_the_names_a_check_may_give(nvd):
    """CHK-03: NVD's records are the CVEs themselves, so there are no aliases to read."""
    store = nvd(
        _cve("CVE-2026-0001", _one(_match(end_excluding="1.26.2"))),
        _cve("CVE-2026-0002", _one(_match(end_excluding="1.0"))),
    )
    matcher = AdvisoryMatcher(
        AdvisoryStore(store.path.with_name("advisories.db")), NvdMatcher(store)
    )
    findings = matcher.match("web1", Inventory((), NOT_COVERED, None, (NGINX,))).findings
    assert matcher.names(findings) == {"CVE-2026-0001"}
    ids = ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"]
    assert matcher.not_named(ids) == ("CVE-2026-0003",)
