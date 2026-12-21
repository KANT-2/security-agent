import asyncio
from unittest.mock import create_autospec

import pytest

from agent.access import CommandResult, OperatingSystem, RootReader, SshSession, Target, commands
from agent.packages import COLLECTORS, OutsidePackage, Package
from agent.results import Unknown, UnknownError, UnknownReason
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
openssh\t0\t8.7p1\t38.el9\tx86_64\topenssh-8.7p1-38.el9.src.rpm\tRed Hat, Inc.
openssh-server\t0\t8.7p1\t38.el9\tx86_64\topenssh-8.7p1-38.el9.src.rpm\tRed Hat, Inc.
glibc\t0\t2.34\t100.el9_4.2\tx86_64\tglibc-2.34-100.el9_4.2.src.rpm\tRed Hat, Inc.
glibc\t0\t2.34\t100.el9_4.2\ti686\tglibc-2.34-100.el9_4.2.src.rpm\tRed Hat, Inc.
java-11-openjdk\t1\t11.0.23.0.9\t3.el9\tx86_64\tjava-11-openjdk-11.0.23.0.9-3.el9.src.rpm\tRed Hat, Inc.
gpg-pubkey\t0\tfd431d51\t4ae0493b\t(none)\t(none)\t(none)
kernel\t0\t5.14.0\t427.13.1.el9_4\tx86_64\tkernel-5.14.0-427.13.1.el9_4.src.rpm\tRed Hat, Inc.
kernel-core\t0\t5.14.0\t427.13.1.el9_4\tx86_64\tkernel-5.14.0-427.13.1.el9_4.src.rpm\tRed Hat, Inc.
kernel\t0\t5.14.0\t427.20.1.el9_4\tx86_64\tkernel-5.14.0-427.20.1.el9_4.src.rpm\tRed Hat, Inc.
kernel-core\t0\t5.14.0\t427.20.1.el9_4\tx86_64\tkernel-5.14.0-427.20.1.el9_4.src.rpm\tRed Hat, Inc.
linux-firmware\t0\t20240310\t143.el9\tnoarch\tlinux-firmware-20240310-143.el9.src.rpm\tRed Hat, Inc.
"""

SUSE_RPM = """\
openssh-server\t0\t8.4p1\t150300.3.22.1\tx86_64\topenssh-8.4p1-150300.3.22.1.src.rpm\tSUSE LLC <https://www.suse.com/>
openssh-clients\t0\t8.4p1\t150300.3.22.1\tx86_64\topenssh-8.4p1-150300.3.22.1.src.rpm\tSUSE LLC <https://www.suse.com/>
kernel-default\t0\t5.14.21\t150500.55.39.1\tx86_64\tkernel-default-5.14.21-150500.55.39.1.nosrc.rpm\tSUSE LLC <https://www.suse.com/>
kernel-default\t0\t5.14.21\t150500.55.44.1\tx86_64\tkernel-default-5.14.21-150500.55.44.1.nosrc.rpm\tSUSE LLC <https://www.suse.com/>
kernel-firmware-all\t0\t20230724\t150500.3.9.1\tnoarch\tkernel-firmware-20230724-150500.3.9.1.src.rpm\tSUSE LLC <https://www.suse.com/>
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


def from_debian(dpkg):
    """What list_apt_origins prints when every installed package came from Debian."""
    lines = [
        "Package files:",
        " 100 /var/lib/dpkg/status",
        "     release a=now",
        " 500 http://deb.debian.org/debian bookworm/main amd64 Packages",
        "     release v=12.5,o=Debian,a=stable,n=bookworm,l=Debian,c=main,b=amd64",
        "     origin deb.debian.org",
        "Pinned packages:",
        "#installed",
    ]
    for line in dpkg.splitlines():
        # A line cut short has no version to give.
        if len(line.split("\t")) != 5:
            continue
        status, binary, version, _, _ = line.split("\t")
        lines += [f"{binary}:", f"  Installed: {version}", "  Version table:"]
        lines.append(
            f" *** {version} 500" if status.endswith(" installed") else f"     {version} 500"
        )
        lines += ["        500 http://deb.debian.org/debian bookworm/main amd64 Packages"]
    return "\n".join(lines) + "\n"


def collect(collector, system, stdout, exit_code=0, answers=None):
    """Run a collector against a server that answers the listing with `stdout`.

    `answers` gives the result of other commands. For dpkg, every package came from Debian unless
    it says otherwise.
    """
    replies = {}
    if collector == "dpkg" and exit_code == 0:
        replies[str(commands.list_apt_origins())] = CommandResult(0, from_debian(stdout), "")
    replies |= {str(command): result for command, result in (answers or {}).items()}
    session = create_autospec(SshSession, instance=True)
    session.run.side_effect = lambda command: replies.get(
        str(command), CommandResult(exit_code, stdout, "")
    )
    target = Target(SERVER, session, create_autospec(RootReader, instance=True))
    inventory = asyncio.run(COLLECTORS[collector].collect(target, system))
    return inventory, [call.args[0] for call in session.run.call_args_list]


@pytest.mark.parametrize("collector", ["dpkg", "rpm", "apk"])
def test_installed_packages_are_listed(collector):
    """Names, versions and source packages match the package manager's own output."""
    system, stdout, command, expected = CASES[collector]
    inventory, sent = collect(collector, system, stdout)
    # The commands come from the list of commands, and nothing else runs (SEC-01).
    origins = [commands.list_apt_origins()] if collector == "dpkg" else []
    assert sent == [command, *origins]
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


@pytest.mark.parametrize(
    "collector, system, stdout, kernels",
    [
        ("dpkg", DEBIAN, DPKG, ("6.1.0-18-amd64", "6.1.0-21-amd64", "6.1.0-22-amd64")),
        ("rpm", RHEL, RPM, ("5.14.0-427.13.1.el9_4.x86_64", "5.14.0-427.20.1.el9_4.x86_64")),
        ("rpm", SLES, SUSE_RPM, ("5.14.21-150500.55.39-default", "5.14.21-150500.55.44-default")),
        ("apk", ALPINE, APK, ("6.6.32-0-lts", "6.6.32-0-virt")),
    ],
)
def test_every_installed_kernel_is_listed_as_uname_names_it(collector, system, stdout, kernels):
    """Their releases only tell whether a newer kernel waits for a reboot (#59). Metapackages,
    headers, firmware and linux-pam are not kernels."""
    inventory, _ = collect(collector, system, stdout)
    assert inventory.kernels == kernels
    if collector != "apk":
        # apk keeps one version of a kernel, so the running one may be gone.
        assert system.running_kernel in kernels


def test_red_hat_debug_and_real_time_kernels_are_named_as_they_run():
    stdout = (
        "kernel-rt-core\t0\t5.14.0\t427.13.1.el9_4\tx86_64\t"
        "kernel-rt-5.14.0-427.13.1.el9_4.src.rpm\tRed Hat, Inc.\n"
        "kernel-debug-core\t0\t5.14.0\t427.13.1.el9_4\tx86_64\t"
        "kernel-5.14.0-427.13.1.el9_4.src.rpm\tRed Hat, Inc.\n"
        "kernel-modules\t0\t5.14.0\t427.20.1.el9_4\tx86_64\t"
        "kernel-5.14.0-427.20.1.el9_4.src.rpm\tRed Hat, Inc.\n"
    )
    inventory, _ = collect("rpm", RHEL, stdout)
    assert inventory.kernels == (
        "5.14.0-427.13.1.el9_4.x86_64",
        "5.14.0-427.13.1.el9_4.x86_64+debug",
    )


def test_suse_base_kernel_is_listed_and_matched_as_it_runs():
    """Minimal installs have kernel-default-base in place of kernel-default. It adds a release of
    its own to the kernel's, and runs as the default flavor."""
    vendor = "SUSE LLC <https://www.suse.com/>"
    stdout = "".join(
        f"kernel-default-base\t0\t5.14.21\t{release}\tx86_64\t"
        f"kernel-default-base-5.14.21-{release}.nosrc.rpm\t{vendor}\n"
        for release in ("150500.55.39.1.150500.6.17.2", "150500.55.44.1.150500.6.19.1")
    )
    inventory, _ = collect("rpm", SLES, stdout)
    assert inventory.kernels == ("5.14.21-150500.55.39-default", "5.14.21-150500.55.44-default")
    # The running one is matched, not reported as missing (VUL-02).
    assert inventory.packages == (
        Package(
            "SUSE:Linux Enterprise Server 15 SP5",
            "kernel-default-base",
            "5.14.21-150500.55.39.1.150500.6.17.2",
        ),
    )
    assert inventory.unknowns == ()


def test_server_without_kernel_packages_lists_no_kernels():
    stdout = "install ok installed\tlibc6\t2.36-9+deb12u7\tglibc\t2.36-9+deb12u7\n"
    inventory, _ = collect("dpkg", DEBIAN, stdout)
    assert inventory.kernels == ()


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


@pytest.mark.parametrize("collector", ["dpkg", "rpm", "apk"])
@pytest.mark.parametrize("stdout", ["", "\n", "?\n"])
def test_a_listing_without_a_package_is_unknown_not_clean(collector, stdout):
    """CHK-04: the program ended well but named no package, so nothing would be matched."""
    system, _, _, _ = CASES[collector]
    with pytest.raises(UnknownError) as raised:
        collect(collector, system, stdout)
    unknown = raised.value.unknown
    assert (unknown.subject, unknown.reason) == (
        COLLECTORS[collector].label,
        UnknownReason.COLLECTION_FAILED,
    )
    assert unknown.detail.endswith("listed no packages")


@pytest.mark.parametrize(
    ("collector", "bad", "program"),
    [
        (
            "dpkg",
            "install ok installed\tnginx\ninstall ok installed\tcurl\t\tcurl\t\n",
            "dpkg-query",
        ),
        ("rpm", "nginx\t0\t1.26.2\ncurl\t0\t\t1.el9\tx86_64\tcurl.src.rpm\tRed Hat, Inc.\n", "rpm"),
        ("apk", "P:nginx\no:nginx\nP:curl\n", "the apk database"),
    ],
)
def test_entries_that_cannot_be_read_are_counted(collector, bad, program):
    """CHK-04: the others are matched, and the report says that some are missing."""
    system, stdout, _, expected = CASES[collector]
    inventory, _ = collect(collector, system, stdout + bad)
    assert [(p.name, p.version) for p in inventory.packages] == expected
    assert inventory.unknowns == (
        Unknown(
            COLLECTORS[collector].label,
            UnknownReason.INCOMPLETE,
            f"2 entries of {program} could not be read",
        ),
    )


@pytest.mark.parametrize(
    "status",
    [
        "install ok unpacked",
        "install ok half-configured",
        "install ok triggers-awaited",
        "install ok triggers-pending",
        "install reinstreq half-installed",
    ],
)
def test_debs_whose_installation_did_not_end_are_listed(status):
    """Their programs are on the server and may run, so they are matched too."""
    stdout = f"{status}\tnginx\t1.22.1-9\tnginx\t1.22.1-9\n"
    inventory, _ = collect("dpkg", DEBIAN, stdout)
    assert [(p.name, p.version) for p in inventory.packages] == [("nginx", "1.22.1-9")]
    assert inventory.unknowns == ()


@pytest.mark.parametrize("status", ["deinstall ok config-files", "unknown ok not-installed"])
def test_debs_without_files_are_left_out(status):
    """dpkg gives no version for a package it only knows the name of."""
    stdout = CASES["dpkg"][1] + f"{status}\tnginx\t\tnginx\t\n"
    inventory, _ = collect("dpkg", DEBIAN, stdout)
    assert "nginx" not in {p.name for p in inventory.packages}
    assert inventory.unknowns == ()


def test_rpm_without_a_source_rpm_is_listed():
    """Some builders name none. Only the keys rpm trusts are not packages."""
    built = "agentd\t0\t1.0\t1\tx86_64\t(none)\tExample\n"
    inventory, _ = collect("rpm", RHEL, RPM + built)
    assert inventory.unknowns == (
        Unknown("packages from Example", UnknownReason.NOT_COVERED, "agentd"),
    )


# What each listing says when the scan account may not read the package database, in English.
DENIED = {
    "dpkg": (
        commands.list_dpkg_packages(),
        "dpkg-query: error: cannot open package info file '/var/lib/dpkg/status': Permission denied",
    ),
    "rpm": (
        commands.list_rpm_packages(),
        "error: cannot open Packages index using db5 - Permission denied (13)",
    ),
    "apk": (commands.list_apk_packages(), "grep: /lib/apk/db/installed: Permission denied"),
}


@pytest.mark.parametrize("collector", ["dpkg", "rpm", "apk"])
def test_a_listing_the_account_may_not_read_is_permission_denied(collector):
    """CHK-04: the reason says so, and none of the program's words is kept."""
    system, _, _, _ = CASES[collector]
    command, message = DENIED[collector]
    assert command.arguments[:2] == ("env", "LC_ALL=C")
    answers = {command: CommandResult(2, "", message + "\n")}
    with pytest.raises(UnknownError) as raised:
        collect(collector, system, "", exit_code=2, answers=answers)
    unknown = raised.value.unknown
    assert (unknown.subject, unknown.reason) == (
        COLLECTORS[collector].label,
        UnknownReason.PERMISSION_DENIED,
    )
    assert "Permission" not in unknown.detail and "/var" not in unknown.detail


def test_container_without_kernel_packages_has_no_kernel_unknown():
    """The kernel of a container belongs to its host."""
    stdout = "install ok installed\tlibc6\t2.36-9+deb12u7\tglibc\t2.36-9+deb12u7\n"
    inventory, _ = collect("dpkg", DEBIAN, stdout)
    assert inventory.unknowns == ()


# Packages of Debian, Debian Backports, Docker's repository and none, as apt-cache policy prints
# them. A security update has replaced the installed openssh in the repository.
APT_POLICY = """\
Package files:
 100 /var/lib/dpkg/status
     release a=now
 500 http://deb.debian.org/debian-security bookworm-security/main amd64 Packages
     release v=12,o=Debian,a=stable-security,n=bookworm-security,l=Debian-Security,c=main,b=amd64
     origin deb.debian.org
 500 http://deb.debian.org/debian bookworm/main amd64 Packages
     release v=12.5,o=Debian,a=stable,n=bookworm,l=Debian,c=main,b=amd64
     origin deb.debian.org
 100 http://deb.debian.org/debian bookworm-backports/main amd64 Packages
     release v=12-backports,o=Debian Backports,a=stable-backports,n=bookworm-backports,l=Debian Backports,c=main,b=amd64
     origin deb.debian.org
 500 https://download.docker.com/linux/debian bookworm/stable amd64 Packages
     release o=Docker,a=bookworm,l=Docker CE,c=stable,b=amd64
     origin download.docker.com
Pinned packages:
#installed
openssh-server:
  Installed: 1:9.2p1-2+deb12u2
  Candidate: 1:9.2p1-2+deb12u3
  Version table:
     1:9.2p1-2+deb12u3 500
        500 http://deb.debian.org/debian-security bookworm-security/main amd64 Packages
 *** 1:9.2p1-2+deb12u2 100
        100 /var/lib/dpkg/status
libc6:
  Installed: 2.36-9+deb12u7
  Candidate: 2.36-9+deb12u7
  Version table:
 *** 2.36-9+deb12u7 500
        500 http://deb.debian.org/debian bookworm/main amd64 Packages
        100 /var/lib/dpkg/status
libc6:i386:
  Installed: 2.36-9+deb12u7
  Candidate: 2.36-9+deb12u7
  Version table:
 *** 2.36-9+deb12u7 500
        500 http://deb.debian.org/debian bookworm/main i386 Packages
        100 /var/lib/dpkg/status
docker-ce:
  Installed: 5:24.0.7-1~debian.12~bookworm
  Candidate: 5:27.3.1-1~debian.12~bookworm
  Version table:
     5:27.3.1-1~debian.12~bookworm 500
        500 https://download.docker.com/linux/debian bookworm/stable amd64 Packages
 *** 5:24.0.7-1~debian.12~bookworm 500
        500 https://download.docker.com/linux/debian bookworm/stable amd64 Packages
        100 /var/lib/dpkg/status
containerd.io:
  Installed: 1.6.26-1
  Candidate: 1.7.22-1
  Version table:
     1.7.22-1 500
        500 https://download.docker.com/linux/debian bookworm/stable amd64 Packages
 *** 1.6.26-1 100
        100 /var/lib/dpkg/status
curl:
  Installed: 8.11.1-1~bpo12+1
  Candidate: 8.11.1-1~bpo12+1
  Version table:
 *** 8.11.1-1~bpo12+1 100
        100 http://deb.debian.org/debian bookworm-backports/main amd64 Packages
        100 /var/lib/dpkg/status
     7.88.1-10+deb12u8 500
        500 http://deb.debian.org/debian bookworm/main amd64 Packages
mytool:
  Installed: 1.0-1
  Candidate: 1.0-1
  Version table:
 *** 1.0-1 100
        100 /var/lib/dpkg/status
old-tool:
  Installed: (none)
  Candidate: (none)
  Version table:
     1.0-1 -1
        100 /var/lib/dpkg/status
"""

THIRD_PARTY_DPKG = """\
install ok installed\topenssh-server\t1:9.2p1-2+deb12u2\topenssh\t1:9.2p1-2+deb12u2
install ok installed\tlibc6\t2.36-9+deb12u7\tglibc\t2.36-9+deb12u7
install ok installed\tdocker-ce\t5:24.0.7-1~debian.12~bookworm\tdocker-ce\t5:24.0.7-1~debian.12~bookworm
install ok installed\tcontainerd.io\t1.6.26-1\tcontainerd.io\t1.6.26-1
install ok installed\tcurl\t8.11.1-1~bpo12+1\tcurl\t8.11.1-1~bpo12+1
install ok installed\tmytool\t1.0-1\tmytool\t1.0-1
deinstall ok config-files\told-tool\t1.0-1\told-tool\t1.0-1
"""


def test_debs_of_other_repositories_are_not_covered():
    """Debian's data does not cover them, so they are listed apart instead of passing as clean.

    An installed version that a security update replaced is still Debian's (CHK-07).
    """
    origins = {commands.list_apt_origins(): CommandResult(0, APT_POLICY, "")}
    inventory, _ = collect("dpkg", DEBIAN, THIRD_PARTY_DPKG, answers=origins)
    assert [(p.name, p.version) for p in inventory.packages] == [
        ("glibc", "2.36-9+deb12u7"),
        ("openssh", "1:9.2p1-2+deb12u2"),
    ]
    assert inventory.unknowns == (
        Unknown("packages from Debian Backports", UnknownReason.NOT_COVERED, "curl"),
        Unknown("packages from Docker", UnknownReason.NOT_COVERED, "containerd.io, docker-ce"),
        Unknown("packages from no configured repository", UnknownReason.NOT_COVERED, "mytool"),
    )
    # With their own names and versions, to be matched against NVD (#108).
    assert inventory.outside == (
        OutsidePackage("dpkg", "containerd.io", "1.6.26-1", "Docker"),
        OutsidePackage("dpkg", "curl", "8.11.1-1~bpo12+1", "Debian Backports"),
        OutsidePackage("dpkg", "docker-ce", "5:24.0.7-1~debian.12~bookworm", "Docker"),
        OutsidePackage("dpkg", "mytool", "1.0-1", "no configured repository"),
    )


def test_unreadable_origins_are_unknown():
    """Every package is still matched, and the report says origins could not be told."""
    origins = {commands.list_apt_origins(): CommandResult(127, "", "")}
    inventory, _ = collect("dpkg", DEBIAN, THIRD_PARTY_DPKG, answers=origins)
    assert len(inventory.packages) == 6
    assert inventory.unknowns == (
        Unknown("package repositories", UnknownReason.INCOMPLETE, "apt-cache exited with 127"),
    )


def test_server_written_origins_are_kept_short_and_printable():
    policy = APT_POLICY.replace("o=Docker,", "o=Docker\x1b[2J" + "x" * 100 + ",")
    origins = {commands.list_apt_origins(): CommandResult(0, policy, "")}
    inventory, _ = collect("dpkg", DEBIAN, THIRD_PARTY_DPKG, answers=origins)
    [docker] = [u for u in inventory.unknowns if "containerd.io" in u.detail]
    assert docker.subject == "packages from Docker[2J" + "x" * 55


EPEL_RPM = """\
openssh\t0\t8.7p1\t38.el9\tx86_64\topenssh-8.7p1-38.el9.src.rpm\tRed Hat, Inc.
htop\t0\t3.3.0\t1.el9\tx86_64\thtop-3.3.0-1.el9.src.rpm\tFedora Project
docker-ce\t3\t24.0.7\t1.el9\tx86_64\tdocker-ce-24.0.7-1.el9.src.rpm\tDocker
containerd.io\t0\t1.6.26\t3.1.el9\tx86_64\tcontainerd.io-1.6.26-3.1.el9.src.rpm\tDocker
mytool\t0\t1.0\t1\tx86_64\tmytool-1.0-1.src.rpm\t(none)
kernel\t0\t5.14.0\t427.13.1.el9_4\tx86_64\tkernel-5.14.0-427.13.1.el9_4.src.rpm\tRed Hat, Inc.
kernel-ml\t0\t6.9.3\t1.el9.elrepo\tx86_64\tkernel-ml-6.9.3-1.el9.elrepo.src.rpm\tThe ELRepo Project (http://elrepo.org)
"""


def test_rpms_of_other_vendors_are_not_covered():
    """EPEL, Docker and self-built packages, and a kernel from ELRepo that runs (CHK-07)."""
    elrepo = OperatingSystem("rhel", "9.4", "RHEL 9.4", "6.9.3-1.el9.elrepo.x86_64")
    inventory, _ = collect("rpm", elrepo, EPEL_RPM)
    assert [(p.name, p.version) for p in inventory.packages] == [("openssh", "8.7p1-38.el9")]
    assert inventory.unknowns == (
        Unknown("packages from Docker", UnknownReason.NOT_COVERED, "containerd.io, docker-ce"),
        Unknown("packages from Fedora Project", UnknownReason.NOT_COVERED, "htop"),
        Unknown(
            "packages from The ELRepo Project (http://elrepo.org)",
            UnknownReason.NOT_COVERED,
            "kernel-ml",
        ),
        Unknown("packages from no vendor", UnknownReason.NOT_COVERED, "mytool"),
    )
    assert inventory.outside == (
        OutsidePackage("rpm", "containerd.io", "1.6.26-3.1.el9", "Docker"),
        OutsidePackage("rpm", "docker-ce", "3:24.0.7-1.el9", "Docker"),
        OutsidePackage("rpm", "htop", "3.3.0-1.el9", "Fedora Project"),
        OutsidePackage(
            "rpm", "kernel-ml", "6.9.3-1.el9.elrepo", "The ELRepo Project (http://elrepo.org)"
        ),
        OutsidePackage("rpm", "mytool", "1.0-1", "no vendor"),
    )


@pytest.mark.parametrize(
    "system, vendor",
    [
        (OperatingSystem("rocky", "9.3", "Rocky 9.3", "x"), "Rocky Enterprise Software Foundation"),
        (OperatingSystem("almalinux", "9.4", "Alma 9.4", "x"), "AlmaLinux"),
        (
            OperatingSystem("opensuse-leap", "15.6", "Leap 15.6", "x"),
            "SUSE LLC <https://www.suse.com/>",
        ),
        (OperatingSystem("opensuse-tumbleweed", "20241211", "Tumbleweed", "x"), "openSUSE"),
    ],
)
def test_each_distribution_knows_its_vendors(system, vendor):
    stdout = f"openssl\t1\t3.0.7\t27.el9\tx86_64\topenssl-3.0.7-27.el9.src.rpm\t{vendor}\n"
    inventory, _ = collect("rpm", system, stdout)
    assert [p.name for p in inventory.packages] == ["openssl"]
    assert inventory.unknowns == ()


def test_ubuntu_pro_packages_are_covered():
    """OSV lists Ubuntu Pro's fixes, so packages from its repositories are matched (VUL-02)."""
    ubuntu = OperatingSystem("ubuntu", "22.04", "Ubuntu 22.04", "5.15.0-1-generic")
    dpkg = "install ok installed\tcurl\t7.81.0-1ubuntu1.20+esm1\tcurl\t7.81.0-1ubuntu1.20+esm1\n"
    policy = """\
Package files:
 510 https://esm.ubuntu.com/apps/ubuntu jammy-apps-security/main amd64 Packages
     release v=22.04,o=UbuntuESMApps,a=jammy-apps-security,n=jammy,l=UbuntuESMApps,c=main,b=amd64
Pinned packages:
#installed
curl:
  Installed: 7.81.0-1ubuntu1.20+esm1
  Version table:
 *** 7.81.0-1ubuntu1.20+esm1 510
        510 https://esm.ubuntu.com/apps/ubuntu jammy-apps-security/main amd64 Packages
"""
    origins = {commands.list_apt_origins(): CommandResult(0, policy, "")}
    inventory, _ = collect("dpkg", ubuntu, dpkg, answers=origins)
    assert [p.name for p in inventory.packages] == ["curl"]
    assert inventory.unknowns == ()


def test_origins_cut_short_are_unknown():
    """apt-cache stopped partway: what it printed is not trusted to be whole."""
    origins = {
        commands.list_apt_origins(): CommandResult(
            100, APT_POLICY[: APT_POLICY.index("docker-ce:")], ""
        )
    }
    inventory, _ = collect("dpkg", DEBIAN, THIRD_PARTY_DPKG, answers=origins)
    assert len(inventory.packages) == 6
    assert inventory.unknowns == (
        Unknown("package repositories", UnknownReason.INCOMPLETE, "apt-cache exited with 100"),
    )
