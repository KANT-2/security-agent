import pytest


@pytest.mark.parametrize(
    "version, vulnerable", [("1:9.2p1-2+deb12u2", True), ("1:9.2p1-2+deb12u3", False)]
)
@pytest.mark.skip(reason="VUL-02: to do")
def test_fixed_version_of_the_distribution_decides(version, vulnerable):
    """CVE-2024-6387 in openssh on Debian 12."""
    raise NotImplementedError


@pytest.mark.parametrize(
    "ecosystem",
    [
        "Debian",
        "Ubuntu",
        "Red Hat",
        "Rocky Linux",
        "AlmaLinux",
        "SUSE",
        "openSUSE",
        "Alpine",
        "PyPI",
        "npm",
    ],
)
@pytest.mark.skip(reason="VUL-02: to do")
def test_affected_and_fixed_versions_differ(ecosystem):
    """Check one real record per ecosystem (VUL-04)."""
    raise NotImplementedError


@pytest.mark.skip(reason="VUL-04: to do")
def test_every_affected_range_is_checked():
    """A version between two affected ranges is not vulnerable."""
    raise NotImplementedError


@pytest.mark.skip(reason="VUL-05: to do")
def test_only_reported_versions_are_malicious():
    """Another version of the same package is not reported."""
    raise NotImplementedError


@pytest.mark.skip(reason="AGT-03: to do")
def test_same_input_gives_the_same_report():
    """Including the order of the findings."""
    raise NotImplementedError


@pytest.mark.skip(reason="CHK-04: to do")
def test_package_without_data_is_unknown():
    """An ecosystem that was never downloaded must not look safe."""
    raise NotImplementedError
