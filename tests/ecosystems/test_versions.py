"""Version order of each package manager, from the cases their own tests use (VUL-02)."""

import time

import pytest

from agent.ecosystems import get_ecosystem
from agent.ecosystems.apk_version import compare_apk
from agent.ecosystems.composer_version import compare_composer
from agent.ecosystems.dpkg_version import compare_dpkg
from agent.ecosystems.maven_version import compare_maven
from agent.ecosystems.npm_version import compare_npm
from agent.ecosystems.nuget_version import compare_nuget
from agent.ecosystems.pypi_version import compare_pypi
from agent.ecosystems.rpm_version import compare_rpm
from agent.ecosystems.rubygems_version import compare_rubygems
from agent.ecosystems.semantic_version import compare_semantic


def order(compare, first, second):
    result = compare(first, second)
    assert compare(second, first) == -result
    return result


@pytest.mark.parametrize(
    "first, second, expected",
    [
        ("1.0", "1.0", 0),
        ("1.0", "1.0-0", 0),
        ("1.0", "1.1", -1),
        ("2.30-1", "2.4-1", 1),
        ("1:1.0", "2.0", 1),
        ("1.0-1", "1.0-2", -1),
        ("1.0~rc1", "1.0", -1),
        ("1.0~~", "1.0~~a", -1),
        ("1.0~~a", "1.0~", -1),
        ("1.0", "1.0a", -1),
        ("1.0", "1.0+b1", -1),
        ("1.0", "1.0.1", -1),
        ("1.0-1~bpo12+1", "1.0-1", -1),
        ("1:9.2p1-2+deb12u2", "1:9.2p1-2+deb12u3", -1),
        ("6.8.0-45.45", "6.8.0-50.51", -1),
        ("1.2-3-4", "1.2-3-5", -1),
    ],
)
def test_dpkg_order(first, second, expected):
    assert order(compare_dpkg, first, second) == expected


@pytest.mark.parametrize(
    "first, second, expected",
    [
        ("1.0", "1.0", 0),
        ("1.0", "2.0", -1),
        ("2.0", "2.0.1", -1),
        ("2.0.1a", "2.0.1", 1),
        ("5.5p1", "5.5p2", -1),
        ("5.5p10", "5.5p1", 1),
        ("10xyz", "10.1xyz", -1),
        ("xyz.4", "8", -1),
        ("1.0aa", "1.0a", 1),
        ("2.0", "2_0", 0),
        ("+_", "_+", 0),
        ("1.0~rc1", "1.0", -1),
        ("1.0~rc1", "1.0~rc2", -1),
        ("1.0~rc1~git123", "1.0~rc1", -1),
        ("1.0^", "1.0", 1),
        ("1.0^git1", "1.01", -1),
        ("1.0^20160101", "1.0.1", -1),
        ("1.0~rc1^git1", "1.0~rc1", 1),
        ("1.0^git1~pre", "1.0^git1", -1),
        ("1:1.0-1", "2.0-1", 1),
        ("0:8.7p1-29.el9_2", "8.7p1-34.el9", -1),
        ("5.14.0-427.13.1.el9_4", "5.14.0-427.13.1.el9_4", 0),
        ("1.0", "1.0-1", 0),
    ],
)
def test_rpm_order(first, second, expected):
    assert order(compare_rpm, first, second) == expected


@pytest.mark.parametrize(
    "first, second, expected",
    [
        ("1.0", "1.0", 0),
        ("1.0", "1.0-r1", -1),
        ("1.0-r1", "1.0-r2", -1),
        ("1.0_rc1", "1.0", -1),
        ("1.0_alpha1", "1.0_beta1", -1),
        ("1.0_beta1", "1.0_pre1", -1),
        ("1.0_pre1", "1.0_rc1", -1),
        ("1.0", "1.0_p1", -1),
        ("1.0_p1", "1.0.1", -1),
        ("1.0", "1.0a", -1),
        ("1.0a", "1.0b", -1),
        ("1.10", "1.9", 1),
        ("1.01", "1.1", -1),
        ("1.0", "1.0.1", -1),
        ("20190514a-r0", "20190618-r0", -1),
        ("3.0.13-r0", "3.0.14-r0", -1),
        ("9.7_p1-r4", "9.7_p1-r5", -1),
        ("2.6.4_p20230601-r0", "2.6.4-r0", 1),
    ],
)
def test_apk_order(first, second, expected):
    assert order(compare_apk, first, second) == expected


@pytest.mark.parametrize(
    "first, second, expected",
    [
        ("2.31.0", "2.31.0", 0),
        ("1.0", "1.0.0", 0),
        ("2.19.1", "2.20.0", -1),
        ("1.0rc1", "1.0", -1),
        ("1.0a1", "1.0b1", -1),
        ("1.0.dev1", "1.0a1", -1),
        ("1.0", "1.0.post1", -1),
        ("1!0.1", "2.0", 1),
        ("1.0+local.1", "1.0", 1),
        ("1.10", "1.9", 1),
        ("v1.0", "1.0", 0),
    ],
)
def test_pypi_order(first, second, expected):
    assert order(compare_pypi, first, second) == expected


@pytest.mark.parametrize(
    "first, second, expected",
    [
        ("4.17.21", "4.17.21", 0),
        ("4.17.20", "4.17.21", -1),
        ("1.10.0", "1.9.0", 1),
        ("1.0.0-rc.1", "1.0.0", -1),
        ("1.0.0-alpha", "1.0.0-alpha.1", -1),
        ("1.0.0-alpha.1", "1.0.0-alpha.beta", -1),
        ("1.0.0-alpha.beta", "1.0.0-beta", -1),
        ("1.0.0-beta.2", "1.0.0-beta.11", -1),
        ("1.0.0-rc.1", "1.0.0-rc.1", 0),
        ("1.0.0+build.1", "1.0.0+build.2", 0),
        ("v2.0.0", "2.0.0", 0),
    ],
)
def test_npm_order(first, second, expected):
    """The precedence examples of Semantic Versioning 2.0, section 11."""
    assert order(compare_npm, first, second) == expected


@pytest.mark.parametrize(
    "first, second, expected",
    [
        ("1.0", "1.0.0", 0),
        ("1.0", "1.0.a", 1),
        ("1.8.2", "0.0.0", 1),
        ("1.8.2", "1.8.2.a", 1),
        ("1.8.2.b", "1.8.2.a", 1),
        ("1.8.2.a10", "1.8.2.a9", 1),
        ("0.beta.1", "0.0.beta.1", 0),
        ("0.0.beta", "0.0.beta.1", -1),
        ("0.0.beta", "0.beta.1", -1),
        ("5.a", "5.0.0.rc2", -1),
        ("5.x", "5.0.0.rc2", 1),
        ("1.0.0-beta", "1.0.0.pre.beta", 0),
        ("1.15.4", "1.15.6", -1),
        ("1.16.0", "1.15.6", 1),
        ("1.10", "1.9", 1),
    ],
)
def test_rubygems_order(first, second, expected):
    """The cases of RubyGems' own test of Gem::Version#<=>, and gems' real versions."""
    assert order(compare_rubygems, first, second) == expected


@pytest.mark.parametrize(
    "first, second, expected",
    [
        ("v5.4.21", "5.4.21", 0),
        ("1.0", "1.0.0.0", 0),
        ("6.5.7", "6.5.8", -1),
        ("7.4.4", "7.4.3", 1),
        ("1.0.0.1", "1.0.0", 1),
        ("1.0.0-alpha", "1.0.0-beta", -1),
        ("1.0.0-beta2", "1.0.0-RC1", -1),
        ("1.0.0-RC1", "1.0.0", -1),
        ("1.0.0RC1", "1.0.0-rc1", 0),
        ("1.0.0-RC", "1.0.0-RC1", -1),
        ("1.0.0-beta.2", "1.0.0-beta.11", -1),
        ("1.0.0", "1.0.0-p1", -1),
        ("1.0.0-patch1", "1.0.0-pl1", 0),
        ("1.0.0+build.2", "1.0.0", 0),
        ("2023.01.15", "2023.02.01", -1),
    ],
)
def test_composer_order(first, second, expected):
    """Composer normalizes versions, then PHP's version_compare orders them."""
    assert order(compare_composer, first, second) == expected


@pytest.mark.parametrize(
    "first, second, expected",
    [
        ("13.0.1", "13.0.1", 0),
        ("12.0.3", "13.0.1", -1),
        ("1.0", "1.0.0.0", 0),
        ("1", "1.0.0", 0),
        ("4.0.0.1", "4.0.0", 1),
        ("1.0.0-rc.1", "1.0.0", -1),
        ("1.0.0-RC.1", "1.0.0-rc.1", 0),
        ("1.0.0-alpha", "1.0.0-alpha.1", -1),
        ("1.0.0-beta.2", "1.0.0-beta.11", -1),
        ("10.0.1-beta1", "10.0.1", -1),
        ("8.0.0-preview.1.23110.8", "8.0.0-rc.1.23419.4", -1),
        ("1.0.0+build.1", "1.0.0+build.2", 0),
    ],
)
def test_nuget_order(first, second, expected):
    """NuGet.Versioning: up to four numbers, and labels in any case."""
    assert order(compare_nuget, first, second) == expected


# Maven's own ComparableVersionTest (maven-artifact 3.9.9): each version is older than the next.
MAVEN_QUALIFIERS = [
    "1-alpha2snapshot",
    "1-alpha2",
    "1-alpha-123",
    "1-beta-2",
    "1-beta123",
    "1-m2",
    "1-m11",
    "1-rc",
    "1-cr2",
    "1-rc123",
    "1-SNAPSHOT",
    "1",
    "1-sp",
    "1-sp2",
    "1-sp123",
    "1-abc",
    "1-def",
    "1-pom-1",
    "1-1-snapshot",
    "1-1",
    "1-2",
    "1-123",
]
MAVEN_NUMBERS = [
    "2.0",
    "2.0.a",
    "2-1",
    "2.0.2",
    "2.0.123",
    "2.1.0",
    "2.1-a",
    "2.1b",
    "2.1-c",
    "2.1-1",
    "2.1.0.1",
    "2.2",
    "2.123",
    "11.a2",
    "11.a11",
    "11.b2",
    "11.b11",
    "11.m2",
    "11.m11",
    "11",
    "11.a",
    "11b",
    "11c",
    "11m",
]


@pytest.mark.parametrize("versions", [MAVEN_QUALIFIERS, MAVEN_NUMBERS])
def test_maven_order_of_its_own_tests(versions):
    """testVersionsQualifier and testVersionsNumber: every pair, both ways."""
    for index, older in enumerate(versions):
        for newer in versions[index + 1 :]:
            assert order(compare_maven, older, newer) == -1, (older, newer)


@pytest.mark.parametrize(
    "first, second",
    [
        ("1", "1.0"),
        ("1", "1.0.0"),
        ("1.0", "1.0.0"),
        ("1", "1-0"),
        ("1", "1.0-0"),
        ("1.0", "1.0-0"),
        ("1a", "1-a"),
        ("1a", "1.0.0-a"),
        ("1.0a", "1-a"),
        ("1x", "1-x"),
        ("1x", "1.0.0-x"),
        ("1.0.0x", "1-x"),
        ("1", "1-ga"),
        ("1", "1-final"),
        ("1", "1-release"),
        ("1ga", "1"),
        ("1release", "1"),
        ("1final", "1"),
        ("1cr", "1rc"),
        ("1a1", "1-alpha-1"),
        ("1-a1", "1-alpha-1"),
        ("1b2", "1-beta-2"),
        ("1m3", "1-milestone-3"),
        ("1X", "1x"),
        ("1GA", "1"),
        ("1RELeaSE", "1"),
        ("1FinaL", "1"),
        ("1cR", "1rC"),
        ("1m3", "1MileStone3"),
        ("4.1.94.Final", "4.1.94"),
        ("2-abc", "2.0.abc"),
        ("2.0.RC", "2.0.0.RC"),
        ("0000000000000000001", "1"),
        ("0000000000000000000", "0"),
        ("1.000000000.1", "1.0.1"),
        ("1-abcdefghijklmnopqrstuvwxyz", "1-ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
    ],
)
def test_maven_equal_versions(first, second):
    """testVersionsEqual, the leading zeros of MNG-6572 and .X as -X of MNG-7644."""
    assert order(compare_maven, first, second) == 0


@pytest.mark.parametrize(
    "older, newer",
    [
        ("1.0-alpha-1", "1.0"),
        ("1.0-alpha-1", "1.0-beta-1"),
        ("1.0-beta-1", "1.0-SNAPSHOT"),
        ("1.0-alpha-1-SNAPSHOT", "1.0-alpha-1"),
        ("1.0", "1.0-1"),
        ("1.0.0", "1.0-1"),
        ("2.0-1", "2.0.1"),
        ("2.0.1-klm", "2.0.1-lmn"),
        ("2.0.1", "2.0.1-xyz"),
        ("2.0.1-xyz", "2.0.1-123"),
        ("6.1.0rc3", "6.1.0"),
        ("6.1.0rc3", "6.1H.5-beta"),
        ("6.1.0", "6.1H.5-beta"),
        ("20190126.230843", "1234567890.12345"),
        ("123456789012345.1H.5-beta", "12345678901234567890.1H.5-beta"),
        ("1-0.alpha", "1"),
        ("1-0.alpha", "1-0.beta"),
        ("1.0.0.RC1", "1.0.0-RC2"),
        # Maven keeps a run of zeros as it is, so ten of them are a long item, greater than 0.
        ("1.0.1", "1.0000000000.1"),
        ("1.0000000000.1", "1.0000000000000000000.1"),
        ("0.1", "0000000000.1"),
        # Versions of OSV's Maven records.
        ("2.0-beta9", "2.0"),
        ("2.14.1", "2.15.0"),
        ("2.12.2", "2.13.0"),
        ("2.3.1", "2.4"),
        ("2.17.1", "2.17.2"),
        ("1.2.1.2-jre17", "2.17.1"),
        ("32.1.2-jre", "32.1.3-jre"),
        ("31.1-android", "32.0.0-android"),
        ("4.1.94.Final", "4.1.100.Final"),
        ("5.3.17", "5.3.18"),
        ("2.13.4.1", "2.13.4.2"),
    ],
)
def test_maven_order(older, newer):
    """testVersionComparing, MNG-5568, MNG-6572, MNG-6964 and MNG-7644."""
    assert order(compare_maven, older, newer) == -1


@pytest.mark.parametrize(
    "first, second, expected",
    [
        ("1.6.0", "1.6.1", -1),
        ("0.9.0", "0.10.0", -1),
        ("v1.4.0", "1.4.0", 0),
        # Go's pseudo-versions sort by their dates, before the release they lead to.
        ("0.0.0-20201216223049-8b5274cf687f", "0.0.0-20211202192323-5770296d904e", -1),
        ("0.3.6-0.20210101000000-abcdef123456", "0.3.6", -1),
        ("0.3.6-0.20210101000000-abcdef123456", "0.3.5", 1),
        ("20.10.24+incompatible", "20.10.24", 0),
        # How OSV begins a range of Go's standard library before its release candidates.
        ("1.22.0-rc.1", "1.22.0-0", 1),
        ("1.21.13", "1.22.0-0", -1),
        # GitHub's records leave out numbers.
        ("0.46", "0.46.0", 0),
        ("136.0.1", "136", 1),
        ("0.45.9", "0.46", -1),
        ("1.0-rc.1", "1.0", -1),
    ],
)
def test_go_and_rust_order(first, second, expected):
    """Semantic Versioning, and records that leave out numbers."""
    assert order(compare_semantic, first, second) == expected


@pytest.mark.parametrize(
    "compare, version",
    [
        (compare_dpkg, ""),
        (compare_dpkg, "1.0 beta"),
        (compare_rpm, ""),
        (compare_rpm, "1.0-1-2"),
        (compare_apk, ""),
        (compare_apk, "1.0-foo"),
        (compare_apk, "1_0"),
        (compare_pypi, ""),
        (compare_pypi, "not a version"),
        (compare_npm, "1.0"),
        (compare_npm, "latest"),
        (compare_rubygems, ""),
        (compare_rubygems, "1.0 beta"),
        (compare_rubygems, "v1.0"),
        (compare_composer, ""),
        (compare_composer, "latest"),
        (compare_nuget, ""),
        (compare_nuget, "v1.0"),
        (compare_nuget, "1.0.0.0.0"),
        (compare_semantic, ""),
        (compare_semantic, "(devel)"),
        (compare_semantic, "1.0.0.0"),
        (compare_maven, ""),
        (compare_maven, "1" + "-1" * 200),
        (compare_maven, "1a" * 200),
    ],
)
def test_what_is_not_a_version_is_refused(compare, version):
    with pytest.raises(ValueError):
        compare(version, version)


@pytest.mark.parametrize(
    "version", ["dev-main", "dev-master", "1.0.x-dev", "2.0.0-dev+abc", "master"]
)
def test_composer_dev_versions_are_not_compared(version):
    """A dev version is a branch at some commit: no range can place it, so it stays unknown."""
    with pytest.raises(ValueError):
        compare_composer(version, "1.0.0")


def test_composer_refuses_a_version_built_to_backtrack_at_once():
    """Versions come from servers. Without Composer's possessive patterns this one takes seconds,
    and each further digit doubles that."""
    started = time.monotonic()
    with pytest.raises(ValueError):
        compare_composer("1.0.0-beta" + "1" * 24 + "x", "1.0.0")
    assert time.monotonic() - started < 1


UNITS = (
    "+",
    "+a",
    "1",
    "0",
    ".0",
    "0.",
    "-1",
    "a",
    "~",
    "^",
    ".",
    "-",
    "_",
    ".a1",
    "_p",
    "-r1",
    ":1",
)


@pytest.mark.parametrize(
    "name",
    ["Debian:12", "Red Hat:enterprise_linux:9", "Alpine:v3.20"]
    + ["PyPI", "npm", "RubyGems", "Packagist", "NuGet", "Go", "crates.io", "Maven"],
)
def test_the_longest_version_a_snapshot_keeps_is_compared_at_once(name):
    """SEC-06: a server chooses its versions, and a slow comparison stops the whole agent.

    A snapshot keeps versions of 256 bytes at most (Package.plain).
    """
    compare = get_ecosystem(name).compare
    started = time.monotonic()
    for unit in UNITS:
        for start in ("", "1.0"):
            for end in ("", " ", "!"):
                version = (start + unit * 256)[: 256 - len(end)] + end
                try:
                    compare(version, "1.0")
                    compare(version, version)
                except ValueError:
                    pass  # Not a version, which is told as one that cannot be compared.
    assert time.monotonic() - started < 2


@pytest.mark.parametrize(
    ("compare", "version"),
    [
        (compare_composer, "1.0" + "+" * 200_000 + " "),
        (compare_rubygems, "1" + ".0" * 100_000),
        (compare_maven, "1" + ".0" * 100_000),
        (compare_maven, "1" + "-1" * 100_000),
    ],
)
def test_time_grows_no_faster_than_the_length(compare, version):
    """Vulnerability data has versions too, and nothing limits their length."""
    started = time.monotonic()
    try:
        compare(version, "1.0")
    except ValueError:
        pass
    assert time.monotonic() - started < 2


@pytest.mark.parametrize("version", ["1.0+build", "1.0+a+b", "v1.0+20130313144700"])
def test_composers_build_metadata_does_not_count(version):
    assert order(compare_composer, version, "1.0") == 0
