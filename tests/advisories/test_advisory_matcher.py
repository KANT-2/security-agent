import asyncio
import json
import random
from pathlib import Path

import pytest

from agent.advisories import AdvisoryMatcher, AdvisoryStore, AdvisoryUpdater, OsvClient
from agent.packages import Inventory, Package
from agent.results import FixStatus, Unknown, UnknownReason

# Real OSV records, cut down to one release and the fields matching uses.
RECORDS = json.loads((Path(__file__).parent / "osv_records.json").read_text())

# For each release: a package, a version the record affects and one it does not.
CASES = {
    "Debian": ("Debian:12", "openssh", "1:9.2p1-2+deb12u2", "1:9.2p1-2+deb12u3"),
    "Ubuntu": ("Ubuntu:22.04:LTS", "openssh", "1:8.9p1-3ubuntu0.7", "1:8.9p1-3ubuntu0.10"),
    "Red Hat": ("Red Hat:enterprise_linux:9", "openssh-server", "8.7p1-38.el9", "8.7p1-38.el9_4.1"),
    "Rocky Linux": (
        "Rocky Linux:9",
        "openssh",
        "9.9p1-12.el9_8.rocky.0.1",
        "9.9p1-13.el9_8.rocky.0.1",
    ),
    "AlmaLinux": ("AlmaLinux:9", "openssh", "8.7p1-38.el9", "8.7p1-38.el9_4.1"),
    "SUSE": (
        "SUSE:Linux Enterprise Server 15 SP6",
        "openssh",
        "9.6p1-150600.4.1",
        "9.6p1-150600.6.3.1",
    ),
    "openSUSE": ("openSUSE:Leap 15.6", "openssh", "9.6p1-150600.4.1", "9.6p1-150600.6.3.1"),
    "Alpine": ("Alpine:v3.20", "openssh", "9.7_p1-r3", "9.7_p1-r4"),
}


@pytest.fixture
def matcher(osv, tmp_path):
    """A matcher whose store holds the real records, downloaded from a fake OSV."""
    for record in RECORDS:
        for affected in record["affected"]:
            osv.add(affected["package"]["ecosystem"].split(":")[0], record)
    store = AdvisoryStore(tmp_path / "advisories.db")
    updater = AdvisoryUpdater(OsvClient(osv.transport), store)
    asyncio.run(updater.update(release for release, *_ in CASES.values()))
    return AdvisoryMatcher(store)


def load(osv, matcher, release, *records):
    """Publish records on the fake OSV and bring a release up to date with them."""
    for record in records:
        osv.change(release.split(":")[0], record)
    updater = AdvisoryUpdater(OsvClient(osv.transport), matcher.store)
    asyncio.run(updater.update([release]))


def report(matcher, *packages):
    return matcher.match("web1", Inventory(packages))


@pytest.mark.parametrize(
    "version, vulnerable", [("1:9.2p1-2+deb12u2", True), ("1:9.2p1-2+deb12u3", False)]
)
def test_fixed_version_of_the_distribution_decides(matcher, version, vulnerable):
    """CVE-2024-6387 in openssh on Debian 12."""
    found = report(matcher, Package("Debian:12", "openssh", version))
    assert [(f.advisory_id, f.fixed_version) for f in found.findings] == (
        [("DEBIAN-CVE-2024-6387", "1:9.2p1-2+deb12u3")] if vulnerable else []
    )
    assert found.unknowns == ()


@pytest.mark.parametrize(
    "ecosystem",
    [
        *CASES,
        pytest.param("PyPI", marks=pytest.mark.skip(reason="VUL-04: to do")),
        pytest.param("npm", marks=pytest.mark.skip(reason="VUL-04: to do")),
    ],
)
def test_affected_and_fixed_versions_differ(matcher, ecosystem):
    """Check one real record per ecosystem (VUL-04)."""
    release, package, affected, fixed = CASES[ecosystem]
    found = report(matcher, Package(release, package, affected), Package(release, package, fixed))
    assert [(f.version, f.fix) for f in found.findings] == [(affected, FixStatus.AVAILABLE)]
    assert found.unknowns == ()


def test_versions_before_the_introduced_one_are_not_affected(matcher):
    """The Alpine record starts at 8.6."""
    assert report(matcher, Package("Alpine:v3.20", "openssh", "8.4_p1-r0")).findings == ()


def test_every_affected_range_is_checked(osv, matcher):
    """A version between two affected ranges is not vulnerable."""
    record = osv.record("DSA-2", "Debian:11", "zlib", "1.1-1")
    record["affected"][0]["ranges"][0]["events"] += [{"introduced": "1.3-1"}, {"fixed": "1.4-1"}]
    load(osv, matcher, "Debian:11", record)
    versions = ["1.0-1", "1.2-1", "1.3-2", "1.5-1"]
    found = report(matcher, *(Package("Debian:11", "zlib", version) for version in versions))
    assert [(f.version, f.fixed_version) for f in found.findings] == [
        ("1.0-1", "1.1-1"),
        ("1.3-2", "1.4-1"),
    ]


def test_fix_in_any_repository_of_a_release_counts(osv, matcher):
    """Red Hat lists a package once for each repository it ships in."""
    record = osv.record("RHSA-1", "Red Hat:enterprise_linux:9::baseos", "kernel", "0:5.14.0-2")
    record["affected"].append(
        osv.record("X", "Red Hat:enterprise_linux:9::realtime", "kernel", "0:5.14.0-1")["affected"][
            0
        ]
    )
    load(osv, matcher, "Red Hat:enterprise_linux:9", record)
    found = report(
        matcher,
        Package("Red Hat:enterprise_linux:9", "kernel", "5.14.0-0"),
        Package("Red Hat:enterprise_linux:9", "kernel", "5.14.0-1"),
    )
    assert [(f.version, f.fixed_version) for f in found.findings] == [("5.14.0-0", "0:5.14.0-1")]


def test_fixes_only_in_ubuntu_pro_are_marked(osv, matcher):
    """Ubuntu Pro has a fix, the archive has none (VUL-02)."""
    record = osv.record("UBUNTU-CVE-2026-1", "Ubuntu:22.04:LTS", "curl")
    record["affected"].append(
        osv.record("X", "Ubuntu:Pro:22.04:LTS", "curl", "7.81.0-1ubuntu1.20+esm1")["affected"][0]
    )
    record["affected"].append(osv.record("X", "Ubuntu:22.04:LTS", "wget")["affected"][0])
    load(osv, matcher, "Ubuntu:22.04:LTS", record)
    found = report(
        matcher,
        Package("Ubuntu:22.04:LTS", "curl", "7.81.0-1ubuntu1.20"),
        Package("Ubuntu:22.04:LTS", "curl", "7.81.0-1ubuntu1.20+esm1"),
        Package("Ubuntu:22.04:LTS", "wget", "1.21.2-2ubuntu1"),
    )
    assert [(f.package, f.version, f.fix, f.fixed_version) for f in found.findings] == [
        ("curl", "7.81.0-1ubuntu1.20", FixStatus.UBUNTU_PRO_ONLY, "7.81.0-1ubuntu1.20+esm1"),
        ("wget", "1.21.2-2ubuntu1", FixStatus.NONE, None),
    ]


@pytest.mark.skip(reason="VUL-05: to do")
def test_only_reported_versions_are_malicious():
    """Another version of the same package is not reported."""
    raise NotImplementedError


def test_same_input_gives_the_same_report(matcher):
    """Including the order of the findings."""
    packages = [
        Package(release, package, affected) for release, package, affected, _ in CASES.values()
    ]
    shuffled = random.Random(4).sample(packages, len(packages))
    assert report(matcher, *packages) == report(matcher, *shuffled)
    assert len(report(matcher, *packages).findings) == len(CASES)


def test_package_without_data_is_unknown(matcher):
    """An ecosystem that was never downloaded must not look safe."""
    found = report(
        matcher,
        Package("Debian:11", "openssh", "1:8.4p1-5"),
        Package("Debian:11", "bash", "5.1-2"),
        Package("Debian:12", "openssh", "1:9.2p1-2+deb12u2"),
    )
    assert found.unknowns == (
        Unknown("Debian:11 packages", UnknownReason.NO_ADVISORY_DATA, "not downloaded"),
    )
    assert len(found.findings) == 1


def test_release_osv_has_no_data_for_is_unknown(osv, matcher):
    """Downloaded, and empty: a similar release's data is not used instead (VUL-02)."""
    load(osv, matcher, "Debian:9")
    found = report(matcher, Package("Debian:9", "openssh", "1:7.4p1-10"))
    assert found.unknowns == (
        Unknown("Debian:9 packages", UnknownReason.NO_ADVISORY_DATA, "OSV has no data for it"),
    )


def test_version_that_cannot_be_compared_is_unknown(matcher):
    found = report(matcher, Package("Debian:12", "openssh", "not a version"))
    assert [(u.reason, u.detail) for u in found.unknowns] == [
        (UnknownReason.INCOMPLETE, "the version cannot be compared")
    ]
    assert found.findings == ()


def test_inventory_unknowns_are_kept(matcher):
    skipped = Unknown("the running kernel", UnknownReason.INCOMPLETE)
    assert matcher.match("web1", Inventory(unknowns=(skipped,))).unknowns == (skipped,)
