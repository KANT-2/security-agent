"""Version order of each package manager, from the cases their own tests use (VUL-02)."""

import pytest

from agent.ecosystems.apk_version import compare_apk
from agent.ecosystems.dpkg_version import compare_dpkg
from agent.ecosystems.rpm_version import compare_rpm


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
    "compare, version",
    [
        (compare_dpkg, ""),
        (compare_dpkg, "1.0 beta"),
        (compare_rpm, ""),
        (compare_rpm, "1.0-1-2"),
        (compare_apk, ""),
        (compare_apk, "1.0-foo"),
        (compare_apk, "1_0"),
    ],
)
def test_what_is_not_a_version_is_refused(compare, version):
    with pytest.raises(ValueError):
        compare(version, version)
