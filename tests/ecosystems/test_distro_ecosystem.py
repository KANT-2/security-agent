import pytest

from agent.access import OperatingSystem
from agent.ecosystems import ECOSYSTEMS, distro_ecosystem
from agent.results import UnknownError, UnknownReason


def names(distro_id, release):
    system = OperatingSystem(distro_id, release, f"{distro_id} {release}", "6.1.0")
    return distro_ecosystem(system).osv_names(system)


@pytest.mark.parametrize(
    "distro_id, release, expected",
    [
        ("debian", "12", ("Debian:12",)),
        ("ubuntu", "22.04", ("Ubuntu:22.04:LTS", "Ubuntu:Pro:22.04:LTS")),
        ("ubuntu", "25.10", ("Ubuntu:25.10",)),
        ("rhel", "9.4", ("Red Hat:enterprise_linux:9",)),
        ("rocky", "9.3", ("Rocky Linux:9",)),
        ("almalinux", "8.10", ("AlmaLinux:8",)),
        ("sles", "15.5", ("SUSE:Linux Enterprise Server 15 SP5",)),
        ("sles_sap", "15", ("SUSE:Linux Enterprise Server 15",)),
        ("opensuse-leap", "15.6", ("openSUSE:Leap 15.6",)),
        ("opensuse-tumbleweed", "20261201", ("openSUSE:Tumbleweed",)),
        ("alpine", "3.20.3", ("Alpine:v3.20",)),
    ],
)
def test_release_is_named_as_in_osv(distro_id, release, expected):
    assert names(distro_id, release) == expected


@pytest.mark.parametrize(
    "distro_id, release",
    [("debian", ""), ("alpine", "3.21_alpha20240923"), ("opensuse-leap", ""), ("rhel", "")],
)
def test_release_without_data_is_unknown(distro_id, release):
    """osv_names raises UnknownError with NO_ADVISORY_DATA instead of using a similar release."""
    with pytest.raises(UnknownError) as raised:
        names(distro_id, release)
    assert raised.value.unknown.reason is UnknownReason.NO_ADVISORY_DATA


@pytest.mark.parametrize(
    "osv_name, release",
    [
        ("Debian:12", "Debian:12"),
        ("Ubuntu:Pro:22.04:LTS", "Ubuntu:22.04:LTS"),
        ("Ubuntu:Pro:FIPS-updates:22.04:LTS", None),
        ("Red Hat:enterprise_linux:9::appstream", "Red Hat:enterprise_linux:9"),
        ("Red Hat:rhel_eus:9.4::baseos", None),
        ("SUSE:Linux Enterprise Module for Python 3 15 SP5", "SUSE:Linux Enterprise Server 15 SP5"),
        ("SUSE:Linux Enterprise Server 15 SP5-LTSS", "SUSE:Linux Enterprise Server 15 SP5"),
        ("SUSE:Linux Enterprise Micro 5.5", None),
        ("openSUSE:Leap 15.6 NonFree", "openSUSE:Leap 15.6"),
        ("openSUSE:Leap Micro 5.5", None),
        ("Alpine:v3.20", "Alpine:v3.20"),
    ],
)
def test_osv_data_of_a_release_is_gathered_under_its_name(osv_name, release):
    ecosystem = ECOSYSTEMS[osv_name.partition(":")[0]]
    assert ecosystem.release(osv_name) == release


def test_every_release_name_maps_onto_itself():
    """What osv_names gives first is the name the data is kept under."""
    for distro_id, release in [("ubuntu", "24.04"), ("sles", "12.5"), ("alpine", "3.19.1")]:
        first, *others = names(distro_id, release)
        ecosystem = ECOSYSTEMS[first.partition(":")[0]]
        assert ecosystem.release(first) == first
        assert all(ecosystem.release(other) == first for other in others)


@pytest.mark.parametrize(
    "name, package, source",
    [
        ("Debian", "linux-signed-amd64", "linux"),
        ("Debian", "linux-signed-6.1-amd64", "linux-6.1"),
        ("Ubuntu", "linux-signed", "linux"),
        ("Ubuntu", "linux-signed-hwe-6.8", "linux-hwe-6.8"),
        ("Debian", "openssh", "openssh"),
    ],
)
def test_signed_kernels_are_named_after_their_kernel(name, package, source):
    assert ECOSYSTEMS[name].normalize(package) == source


def test_only_ubuntu_pro_needs_a_subscription():
    assert ECOSYSTEMS["Ubuntu"].needs_subscription("Ubuntu:Pro:22.04:LTS")
    assert not ECOSYSTEMS["Ubuntu"].needs_subscription("Ubuntu:22.04:LTS")
