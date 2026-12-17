import asyncio
from unittest.mock import create_autospec

import pytest

from agent.access import CommandResult, OperatingSystem, RootReader, SshSession, Target, commands
from agent.packages import COLLECTORS, Package
from agent.results import UnknownError, UnknownReason
from agent.servers import Server

SERVER = Server("web1", "web1.internal", "scan", "/keys/scan", "ssh-ed25519 AAAA")

DPKG = """\
install ok installed\topenssh-server\t1:9.2p1-2+deb12u2\topenssh\t1:9.2p1-2+deb12u2
install ok installed\topenssh-client\t1:9.2p1-2+deb12u2\topenssh\t1:9.2p1-2+deb12u2
install ok installed\tlibc6\t2.36-9+deb12u7\tglibc\t2.36-9+deb12u7
install ok installed\tbash\t5.2.15-2+b7\tbash\t5.2.15-2
hold ok installed\tlibssl3\t3.0.13-1~deb12u1\topenssl\t3.0.13-1~deb12u1
deinstall ok config-files\told-tool\t1.0-1\told-tool\t1.0-1
install ok installed\tlinux-image-6.1.0-21-amd64\t6.1.90-1\tlinux-signed-amd64\t6.1.90+1
install ok installed\tlinux-headers-6.1.0-21-amd64\t6.1.90-1\tlinux\t6.1.90-1
install ok installed\tlinux-image-6.1.0-18-amd64\t6.1.76-1\tlinux-signed-amd64\t6.1.76+1
install ok installed\tlinux-image-6.1.0-22-amd64\t6.1.94-1\tlinux-signed-amd64\t6.1.94+1
install ok installed\tlinux-image-amd64\t6.1.94-1\tlinux-signed-amd64\t6.1.94+1
install ok installed\tlinux-libc-dev\t6.1.94-1\tlinux\t6.1.94-1
install ok installed\tlinux-base\t4.9\tlinux-base\t4.9
"""

RPM = """\
openssh\t0\t8.7p1\t38.el9\tx86_64\topenssh-8.7p1-38.el9.src.rpm
openssh-server\t0\t8.7p1\t38.el9\tx86_64\topenssh-8.7p1-38.el9.src.rpm
glibc\t0\t2.34\t100.el9_4.2\tx86_64\tglibc-2.34-100.el9_4.2.src.rpm
glibc\t0\t2.34\t100.el9_4.2\ti686\tglibc-2.34-100.el9_4.2.src.rpm
java-11-openjdk\t1\t11.0.23.0.9\t3.el9\tx86_64\tjava-11-openjdk-11.0.23.0.9-3.el9.src.rpm
gpg-pubkey\t0\tfd431d51\t4ae0493b\t(none)\t(none)
kernel\t0\t5.14.0\t427.13.1.el9_4\tx86_64\tkernel-5.14.0-427.13.1.el9_4.src.rpm
kernel-core\t0\t5.14.0\t427.13.1.el9_4\tx86_64\tkernel-5.14.0-427.13.1.el9_4.src.rpm
kernel\t0\t5.14.0\t427.20.1.el9_4\tx86_64\tkernel-5.14.0-427.20.1.el9_4.src.rpm
kernel-core\t0\t5.14.0\t427.20.1.el9_4\tx86_64\tkernel-5.14.0-427.20.1.el9_4.src.rpm
linux-firmware\t0\t20240310\t143.el9\tnoarch\tlinux-firmware-20240310-143.el9.src.rpm
"""

SUSE_RPM = """\
openssh-server\t0\t8.4p1\t150300.3.22.1\tx86_64\topenssh-8.4p1-150300.3.22.1.src.rpm
openssh-clients\t0\t8.4p1\t150300.3.22.1\tx86_64\topenssh-8.4p1-150300.3.22.1.src.rpm
kernel-default\t0\t5.14.21\t150500.55.39.1\tx86_64\tkernel-default-5.14.21-150500.55.39.1.nosrc.rpm
kernel-default\t0\t5.14.21\t150500.55.44.1\tx86_64\tkernel-default-5.14.21-150500.55.44.1.nosrc.rpm
kernel-firmware-all\t0\t20230724\t150500.3.9.1\tnoarch\tkernel-firmware-20230724-150500.3.9.1.src.rpm
"""

APK = """\
P:musl
V:1.2.5-r0
o:musl
P:libcrypto3
V:3.3.1-r0
o:openssl
P:busybox
V:1.36.1-r29
P:linux-lts
V:6.6.32-r0
o:linux-lts
P:linux-lts-dev
V:6.6.32-r0
o:linux-lts
P:linux-virt
V:6.6.32-r0
o:linux-virt
P:linux-pam
V:1.6.0-r0
o:linux-pam
"""

DEBIAN = OperatingSystem("debian", "12", "Debian 12", "6.1.0-21-amd64")
RHEL = OperatingSystem("rhel", "9.4", "RHEL 9.4", "5.14.0-427.13.1.el9_4.x86_64")
SLES = OperatingSystem("sles", "15.5", "SLES 15 SP5", "5.14.21-150500.55.39-default")
ALPINE = OperatingSystem("alpine", "3.20.3", "Alpine 3.20", "6.6.31-0-lts")

CASES = {
    "dpkg": (
        DEBIAN,
        DPKG,
        commands.list_dpkg_packages(),
        [
            ("bash", "5.2.15-2"),
            ("glibc", "2.36-9+deb12u7"),
            ("linux", "6.1.90-1"),
            ("linux-base", "4.9"),
            ("openssh", "1:9.2p1-2+deb12u2"),
            ("openssl", "3.0.13-1~deb12u1"),
        ],
    ),
    "rpm": (
        RHEL,
        RPM,
        commands.list_rpm_packages(),
        [
            ("glibc", "2.34-100.el9_4.2"),
            ("java-11-openjdk", "1:11.0.23.0.9-3.el9"),
            ("kernel", "5.14.0-427.13.1.el9_4"),
            ("kernel-core", "5.14.0-427.13.1.el9_4"),
            ("linux-firmware", "20240310-143.el9"),
            ("openssh", "8.7p1-38.el9"),
            ("openssh-server", "8.7p1-38.el9"),
        ],
    ),
    "apk": (
        ALPINE,
        APK,
        commands.list_apk_packages(),
        [
            ("busybox", "1.36.1-r29"),
            ("linux-lts", "6.6.31-r0"),
            ("linux-pam", "1.6.0-r0"),
            ("musl", "1.2.5-r0"),
            ("openssl", "3.3.1-r0"),
        ],
    ),
}


def collect(collector, system, stdout, exit_code=0):
    session = create_autospec(SshSession, instance=True)
    session.run.return_value = CommandResult(exit_code, stdout, "")
    target = Target(SERVER, session, create_autospec(RootReader, instance=True))
    inventory = asyncio.run(COLLECTORS[collector].collect(target, system))
    return inventory, [call.args[0] for call in session.run.call_args_list]


@pytest.mark.parametrize("collector", ["dpkg", "rpm", "apk"])
def test_installed_packages_are_listed(collector):
    """Names, versions and source packages match the package manager's own output."""
    system, stdout, command, expected = CASES[collector]
    inventory, sent = collect(collector, system, stdout)
    # The command comes from the list of commands, and nothing else runs (SEC-01).
    assert sent == [command]
    [release] = {package.ecosystem for package in inventory.packages}
    assert [(p.name, p.version) for p in inventory.packages] == expected
    assert inventory.unknowns == ()
    assert release == {"dpkg": "Debian:12", "rpm": "Red Hat:enterprise_linux:9"}.get(
        collector, "Alpine:v3.20"
    )


def test_suse_packages_are_named_by_their_source():
    """As OSV lists them. Red Hat and its rebuilds are listed by binary name."""
    inventory, _ = collect("rpm", SLES, SUSE_RPM)
    assert inventory.packages == (
        Package("SUSE:Linux Enterprise Server 15 SP5", "kernel-default", "5.14.21-150500.55.39.1"),
        Package("SUSE:Linux Enterprise Server 15 SP5", "kernel-firmware", "20230724-150500.3.9.1"),
        Package("SUSE:Linux Enterprise Server 15 SP5", "openssh", "8.4p1-150300.3.22.1"),
    )


@pytest.mark.parametrize("collector", ["dpkg", "rpm", "apk"])
def test_only_the_running_kernel_is_listed(collector):
    """Other installed kernels are left out."""
    system, stdout, _, _ = CASES[collector]
    inventory, _ = collect(collector, system, stdout)
    kernels = [p for p in inventory.packages if p.name in ("linux", "kernel", "linux-lts")]
    assert {p.version for p in kernels} == {
        "dpkg": {"6.1.90-1"},
        "rpm": {"5.14.0-427.13.1.el9_4"},
        "apk": {"6.6.31-r0"},
    }[collector]
    assert not [p for p in inventory.packages if p.name == "linux-virt"]


@pytest.mark.parametrize("collector, system", [("dpkg", DEBIAN), ("rpm", RHEL)])
def test_running_kernel_without_its_package_is_unknown(collector, system):
    """Kernels are installed, but not the one that runs: it cannot be checked (CHK-04)."""
    rebooted = OperatingSystem(system.distro_id, system.release, system.label, "9.9.9-1-amd64")
    inventory, _ = collect(collector, rebooted, CASES[collector][1])
    assert [(u.subject, u.reason) for u in inventory.unknowns] == [
        ("the running kernel", UnknownReason.INCOMPLETE)
    ]
    assert not [p for p in inventory.packages if p.name in ("linux", "kernel", "kernel-core")]


@pytest.mark.parametrize("collector", ["dpkg", "rpm", "apk"])
def test_failed_listing_is_unknown(collector):
    system, _, _, _ = CASES[collector]
    with pytest.raises(UnknownError) as raised:
        collect(collector, system, "", exit_code=2)
    assert raised.value.unknown.reason is UnknownReason.COLLECTION_FAILED
    assert raised.value.unknown.subject == COLLECTORS[collector].label


def test_container_without_kernel_packages_has_no_kernel_unknown():
    """The kernel of a container belongs to its host."""
    stdout = "install ok installed\tlibc6\t2.36-9+deb12u7\tglibc\t2.36-9+deb12u7\n"
    inventory, _ = collect("dpkg", DEBIAN, stdout)
    assert inventory.unknowns == ()
