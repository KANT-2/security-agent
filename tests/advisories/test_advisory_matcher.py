import asyncio
import json
import random
from pathlib import Path

import pytest

from agent.advisories import AdvisoryMatcher, AdvisoryStore, AdvisoryUpdater, OsvClient
from agent.packages import Inventory, Package
from agent.results import FixStatus, Status, Unknown, UnknownReason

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
    "PyPI": ("PyPI", "requests", "2.30.0", "2.31.0"),
    "npm": ("npm", "lodash", "4.17.20", "4.17.21"),
    "RubyGems": ("RubyGems", "nokogiri", "1.15.5", "1.15.6"),
    "Packagist": ("Packagist", "guzzlehttp/guzzle", "7.4.3", "7.4.4"),
    "NuGet": ("NuGet", "Newtonsoft.Json", "12.0.3", "13.0.1"),
    "Go": ("Go", "golang.org/x/text", "0.3.5", "0.3.7"),
    "crates.io": ("crates.io", "smallvec", "1.6.0", "1.6.1"),
    "Maven": ("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1", "2.15.0"),
}
# The groupIds OSV's Log4Shell record names log4j-core under.
LOG4J_CORE = [
    "com.guicedee.services:log4j-core",
    "org.apache.logging.log4j:log4j-core",
    "uk.co.nichesolutions.logging.log4j:log4j-core",
]
FAT_JAR = "/srv/shop/shop.jar"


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
    list(CASES),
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


def test_only_reported_versions_are_malicious(osv, matcher):
    """Another version of the same package is not reported (VUL-05)."""
    record = osv.record("MAL-2026-1", "npm", "colors-js")
    record["affected"][0] = {
        "package": {"ecosystem": "npm", "name": "colors-js"},
        "versions": ["1.4.1", "1.4.2"],
    }
    everything = osv.record("MAL-2026-2", "npm", "event-steam")
    load(osv, matcher, "npm", record, everything)
    found = report(
        matcher,
        Package("npm", "colors-js", "1.4.0", "/srv/web/node_modules"),
        Package("npm", "colors-js", "1.4.2", "/srv/api/node_modules"),
        Package("npm", "event-steam", "0.0.1", "/srv/api/node_modules"),
    )
    assert [(f.package, f.version, f.location, f.malicious) for f in found.findings] == [
        ("colors-js", "1.4.2", "/srv/api/node_modules", True),
        ("event-steam", "0.0.1", "/srv/api/node_modules", True),
    ]


@pytest.mark.parametrize("release", ["RubyGems", "NuGet", "Packagist", "Maven"])
def test_malicious_packages_are_found_in_the_other_ecosystems(osv, matcher, release):
    """OSV has malicious package records for RubyGems, NuGet and Maven too (VUL-05)."""
    name = {"Packagist": "evil/evil", "Maven": "com.evil:evil"}.get(release, "evil")
    load(osv, matcher, release, osv.record("MAL-2026-3", release, name))
    found = report(matcher, Package(release, name, "1.0.0", "/srv/app"))
    assert [(f.advisory_id, f.malicious, f.location) for f in found.findings] == [
        ("MAL-2026-3", True, "/srv/app")
    ]


@pytest.mark.parametrize(
    "release, written, recorded",
    [
        ("NuGet", "newtonsoft.json", "Newtonsoft.Json"),
        ("Packagist", "GuzzleHttp/Guzzle", "guzzlehttp/guzzle"),
    ],
)
def test_nuget_and_packagist_names_are_matched_in_any_case(matcher, release, written, recorded):
    """Their registries do not tell names apart by case."""
    version = CASES[release][2]
    found = report(matcher, Package(release, written, version))
    assert [(f.package, f.version) for f in found.findings] == [(written, version)]


def test_ruby_gem_names_keep_their_case(osv, matcher):
    """RubyGems took names that differ only in case, and OSV keeps them as they are."""
    load(osv, matcher, "RubyGems", osv.record("GHSA-4", "RubyGems", "RedCloth", "4.3.3"))
    assert len(report(matcher, Package("RubyGems", "RedCloth", "4.2.9")).findings) == 1
    assert report(matcher, Package("RubyGems", "redcloth", "4.2.9")).findings == ()


def test_composer_dev_version_with_a_record_is_unknown(matcher):
    """A branch such as dev-main may hold the vulnerable code: it is not taken for safe."""
    found = report(
        matcher,
        Package("Packagist", "guzzlehttp/guzzle", "dev-master", "/var/www/app/vendor"),
        Package("Packagist", "monolog/monolog", "dev-main", "/var/www/app/vendor"),
    )
    assert found.findings == ()
    assert found.unknowns == (
        Unknown(
            "Packagist guzzlehttp/guzzle dev-master",
            UnknownReason.INCOMPLETE,
            "the version cannot be compared",
        ),
    )


def test_python_names_are_matched_however_they_are_written(osv, matcher):
    """PEP 503: the folder says PyYAML, the record pyyaml (VUL-04)."""
    load(osv, matcher, "PyPI", osv.record("GHSA-8q59-q68h-6hv4", "PyPI", "pyyaml", "5.4"))
    found = report(matcher, Package("PyPI", "PyYAML", "5.3.1", "/opt/app/venv/lib"))
    assert [(f.advisory_id, f.package, f.location) for f in found.findings] == [
        ("GHSA-8q59-q68h-6hv4", "PyYAML", "/opt/app/venv/lib")
    ]


def test_each_location_of_a_library_is_reported(matcher):
    """The same library in two environments is two findings, each with its place (VUL-04)."""
    found = report(
        matcher,
        Package("PyPI", "requests", "2.30.0", "/opt/app/venv/lib/python3.11/site-packages"),
        Package("PyPI", "requests", "2.30.0", "/opt/api/.venv/lib/python3.12/site-packages"),
        Package("PyPI", "requests", "2.31.0", "/opt/new/venv/lib/python3.12/site-packages"),
    )
    assert [f.location for f in found.findings] == [
        "/opt/api/.venv/lib/python3.12/site-packages",
        "/opt/app/venv/lib/python3.11/site-packages",
    ]


def test_records_are_kept_for_each_ecosystem_they_name(matcher):
    """The lodash record also names a Ruby gem: each is kept under its own ecosystem."""
    assert [a.id for a in matcher.store.find("RubyGems", "lodash-rails")] == ["GHSA-35jh-r3h4-6jhm"]
    assert matcher.store.find("npm", "lodash-rails") == []
    assert [a.id for a in matcher.store.find("npm", "lodash-es")] == ["GHSA-35jh-r3h4-6jhm"]


def test_records_of_other_ecosystems_are_left_out(osv, matcher):
    """A record that also names a Hex package, which nothing here reads."""
    record = osv.record("GHSA-2", "npm", "jackson-js", "1.1.0")
    record["affected"].append(osv.record("X", "Hex", "jackson", "1.2.0")["affected"][0])
    load(osv, matcher, "npm", record)
    assert matcher.store.find("Hex", "jackson") == []
    assert [a.id for a in matcher.store.find("npm", "jackson-js")] == ["GHSA-2"]


@pytest.mark.parametrize(
    "release, package, versions",
    [
        (
            "Packagist",
            "guzzlehttp/guzzle",
            {"3.9.0": None, "6.5.6": "6.5.7", "6.5.7": None, "7.4.3": "7.4.4", "7.4.4": None},
        ),
        (
            "RubyGems",
            "nokogiri",
            {"1.15.5": "1.15.6", "1.15.6": None, "1.16.1": "1.16.2", "1.16.2": None},
        ),
        (
            "Maven",
            "org.apache.logging.log4j:log4j-core",
            {
                "2.0-beta8": None,
                "2.0-beta9": "2.3.1",
                "2.3": "2.3.1",
                "2.3.1": None,
                "2.3.2": None,
                "2.4": "2.12.2",
                "2.12.1": "2.12.2",
                "2.12.2": None,
                "2.13.0-rc1": None,
                "2.13.0": "2.15.0",
                "2.14.1": "2.15.0",
                "2.15.0": None,
            },
        ),
    ],
)
def test_ranges_in_entries_of_their_own_are_all_checked(matcher, release, package, versions):
    """GitHub's records list a package once for each affected range (VUL-04).

    Each entry is a range of the same list, not a repository whose fix would count for all.
    """
    found = report(matcher, *(Package(release, package, version) for version in versions))
    assert {f.version: f.fixed_version for f in found.findings} == {
        version: fixed for version, fixed in versions.items() if fixed
    }
    assert found.unknowns == ()


def test_split_ranges_count_for_python_and_npm_too(osv, matcher):
    """The same holds for the ecosystems matched before: a version in the second range."""
    record = osv.record("GHSA-3", "npm", "split", "6.5.7", "4.0.0")
    record["affected"].append(osv.record("X", "npm", "split", "7.4.4", "7.0.0")["affected"][0])
    load(osv, matcher, "npm", record)
    found = report(matcher, *(Package("npm", "split", v) for v in ("6.5.6", "7.4.3", "7.4.4")))
    assert [(f.version, f.fixed_version) for f in found.findings] == [
        ("6.5.6", "6.5.7"),
        ("7.4.3", "7.4.4"),
    ]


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


def test_software_nothing_can_check_is_reported_apart(matcher):
    """It is not an unknown, so the server can still be OK (CHK-07)."""
    docker = Unknown("packages from Docker", UnknownReason.NOT_COVERED, "docker-ce")
    containers = Unknown("containers and images", UnknownReason.NOT_COVERED, "Docker")
    inventory = Inventory(
        (Package("Debian:12", "openssh", "1:9.2p1-2+deb12u3"),), unknowns=(docker, containers)
    )
    found = matcher.match("web1", inventory)
    assert found.not_covered == (containers, docker)
    assert found.unknowns == ()
    assert found.status is Status.OK


def test_a_package_that_cannot_be_kept_now_is_unknown_in_an_old_snapshot(matcher):
    """SEC-06: snapshots from before collecting left such packages out are still judged."""
    old = Package("Packagist", "guzzlehttp/guzzle", "7.4.3" + "+" * 100_000 + "\n", "/srv/app")
    kept = Package("Packagist", "guzzlehttp/guzzle", "7.4.3", "/srv/shop")
    report = matcher.match("web1", Inventory((old, kept)))
    assert {finding.location for finding in report.findings} == {"/srv/shop"}
    assert report.unknowns == (
        Unknown(
            "Packagist guzzlehttp/guzzle",
            UnknownReason.INCOMPLETE,
            "its name, version or place cannot be used",
        ),
    )


def test_vulnerabilities_found_go_by_their_records_and_the_cves_these_name(matcher):
    """CHK-03: a check names the CVE, and each distribution's record has an id of its own."""
    for release, package in (
        ("Debian:12", "openssh"),
        ("Ubuntu:22.04:LTS", "openssh"),
        ("Red Hat:enterprise_linux:9", "openssh-server"),
        ("SUSE:Linux Enterprise Server 15 SP6", "openssh"),
    ):
        affected = next(case[2] for case in CASES.values() if case[0] == release)
        inventory = Inventory((Package(release, package, affected),))
        findings = matcher.match("web1", inventory).findings
        names = matcher.names(findings)
        assert "CVE-2024-6387" in names and {f.advisory_id for f in findings} <= names, release
    assert matcher.names(()) == frozenset()


def test_vulnerabilities_in_containers_do_not_make_checks_of_the_server_run(matcher):
    """#200: a check weighs them against the server's settings, which are not the container's."""
    affected = next(case[2] for case in CASES.values() if case[0] == "Debian:12")
    place = "container web (nginx:1.25)"
    inventory = Inventory((Package("Debian:12", "openssh", affected, place),))
    findings = matcher.match("web1", inventory).findings
    assert findings and matcher.names(findings) == frozenset()


def test_ids_the_data_does_not_name_are_told(matcher):
    assert matcher.not_named(["CVE-2024-6387", "CVE-2042-6387"]) == ("CVE-2042-6387",)


def test_maven_names_keep_their_case(matcher):
    """Maven repositories find artifacts by path, and OSV compares Maven names as they are."""
    found = report(matcher, Package("Maven", "org.apache.logging.log4j:Log4j-Core", "2.14.1"))
    assert found.findings == ()
    assert found.unknowns == ()


def test_a_jar_known_by_its_name_is_matched_with_the_one_group_of_its_artifact(matcher):
    """BOOT-INF/lib/pax-logging-log4j2-1.11.9.jar: one package in the data has the artifactId,
    so the jar is taken for it, and its place stays (decided 2026-12-22)."""
    place = f"{FAT_JAR}!/BOOT-INF/lib/pax-logging-log4j2-1.11.9.jar"
    found = report(matcher, Package("Maven", "pax-logging-log4j2", "1.11.9", place))
    assert [
        (f.advisory_id, f.package, f.version, f.fixed_version, f.location) for f in found.findings
    ] == [
        (
            "GHSA-jfh8-c2jp-5v3q",
            "org.ops4j.pax.logging:pax-logging-log4j2",
            "1.11.9",
            "1.11.10",
            place,
        )
    ]
    assert found.unknowns == ()
    assert "CVE-2021-44228" in matcher.names(found.findings)


def test_a_jar_whose_artifact_several_groups_have_is_unknown(matcher):
    """BOOT-INF/lib/log4j-core-2.14.1.jar: OSV names log4j-core under three groupIds, and the
    jar's name tells none. The unknown names them and where the jar is, once for each version
    (CHK-04)."""
    places = [
        f"{FAT_JAR}!/BOOT-INF/lib/log4j-core-2.14.1.jar",
        "/srv/api.war!/WEB-INF/lib/log4j-core-2.14.1.jar",
    ]
    found = report(matcher, *(Package("Maven", "log4j-core", "2.14.1", place) for place in places))
    assert found.findings == ()
    assert found.unknowns == (
        Unknown(
            "Maven log4j-core 2.14.1",
            UnknownReason.INCOMPLETE,
            "its groupId is not known, and 3 packages in the data have the artifactId"
            f" log4j-core: {', '.join(LOG4J_CORE)}; found in {places[1]}, {places[0]}",
        ),
    )
    assert found.status is Status.UNKNOWN


def test_many_groups_of_an_artifact_are_cut_short(osv, matcher):
    records = [osv.record(f"GHSA-{n}", "Maven", f"com.group{n}:shared", "2.0") for n in range(8)]
    load(osv, matcher, "Maven", *records)
    # Every candidate's record covers 1.0, the first one's too: none is taken for the jar.
    assert report(matcher, Package("Maven", "com.group0:shared", "1.0")).findings
    places = [f"/srv/app{n}.jar!/lib/shared-1.0.jar" for n in range(5)]
    found = report(matcher, *(Package("Maven", "shared", "1.0", place) for place in places))
    assert found.findings == ()
    [unknown] = found.unknowns
    assert unknown.detail.endswith(
        "artifactId shared: com.group0:shared, com.group1:shared, com.group2:shared,"
        " com.group3:shared, com.group4:shared and 3 more;"
        f" found in {places[0]}, {places[1]}, {places[2]} and 2 more"
    )


def test_a_jar_whose_artifact_the_data_does_not_have_adds_nothing(matcher):
    """No package in the data has the artifactId: no record names it, whatever its group."""
    found = report(
        matcher,
        Package("Maven", "commons-text", "1.9", f"{FAT_JAR}!/BOOT-INF/lib/commons-text-1.9.jar"),
    )
    assert found.findings == ()
    assert found.unknowns == ()


def test_a_malicious_jar_known_by_its_name_is_found(osv, matcher):
    record = osv.record("MAL-2026-5", "Maven", "io.evil:evil-logging")
    record["affected"][0]["versions"] = ["0.0.1"]
    load(osv, matcher, "Maven", record)
    found = report(
        matcher,
        Package(
            "Maven", "evil-logging", "0.0.1", f"{FAT_JAR}!/BOOT-INF/lib/evil-logging-0.0.1.jar"
        ),
    )
    assert [(f.advisory_id, f.package, f.malicious) for f in found.findings] == [
        ("MAL-2026-5", "io.evil:evil-logging", True)
    ]
    # The record covers every version, but another library of the name is not called malicious.
    found = report(matcher, Package("Maven", "evil-logging", "8.3.3"))
    assert found.findings == ()
    assert [unknown.subject for unknown in found.unknowns] == ["Maven evil-logging 8.3.3"]


def test_a_company_jar_is_not_taken_for_a_package_of_the_same_name(osv, matcher):
    """common-0.0.1-SNAPSHOT.jar is no release of the one package the data has as `common`. It may
    still be it, so it is unknown where that package would be vulnerable, once for each version
    (CHK-04, decided 2026-12-22)."""
    record = osv.record("GHSA-1", "Maven", "io.dataease:common", "2.10.1")
    record["affected"][0]["versions"] = ["2.9.0", "2.10.0"]
    load(osv, matcher, "Maven", record)
    places = [f"/srv/app{n}.jar!/BOOT-INF/lib/common-0.0.1-SNAPSHOT.jar" for n in range(2)]
    own = [Package("Maven", "common", "0.0.1-SNAPSHOT", place) for place in places]
    found = report(matcher, *own, Package("Maven", "common", "3.0-SNAPSHOT"))
    assert found.findings == ()
    assert found.unknowns == (
        Unknown(
            "Maven common 0.0.1-SNAPSHOT",
            UnknownReason.INCOMPLETE,
            "its groupId is not known: it may be io.dataease:common, which is vulnerable in this"
            " version, or another library of the same name, as the data does not list this version"
            f" as a release; found in {places[0]}, {places[1]}",
        ),
    )
    # A listed release is the library, and a jar that tells its groupId needs no list.
    assert report(matcher, Package("Maven", "common", "2.10.0")).unknowns == ()
    for name, version in (("common", "2.10.0"), ("io.dataease:common", "0.0.1-SNAPSHOT")):
        [finding] = report(matcher, Package("Maven", name, version)).findings
        assert (finding.package, finding.version) == ("io.dataease:common", version)


def test_maven_without_data_is_unknown_for_jars_known_by_name_too(osv, tmp_path):
    """The groupId is never looked up in data that was not downloaded."""
    found = AdvisoryMatcher(AdvisoryStore(tmp_path / "empty.db")).match(
        "web1", Inventory((Package("Maven", "log4j-core", "2.14.1"),))
    )
    assert found.unknowns == (
        Unknown("Maven packages", UnknownReason.NO_ADVISORY_DATA, "not downloaded"),
    )
