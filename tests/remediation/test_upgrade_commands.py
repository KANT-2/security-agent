"""The commands of runbooks, run by bash with stand-ins for the package managers (#236, #237).

The stand-ins print what the real ones do of a server's packages, and keep the arguments of the
command that would change it. Nothing on this computer is changed.
"""

import subprocess

import pytest

from agent.remediation import (
    Impact,
    NoUpgradeTester,
    Restart,
    RunbookCommandKind,
    RunbookWriter,
    ServerImpact,
    UpgradeAnalyzer,
    runbook_commands,
)
from agent.results import FixStatus

DEBIAN = """\
installed libc6 2.36-9 glibc
installed linux-image-6.1.0-21-amd64 6.1.90-1 linux-signed-amd64
config-files linux-image-6.1.0-18-amd64 6.1.76-1 linux-signed-amd64
installed linux-image-amd64 6.1.90-1 linux-signed-amd64
installed linux-libc-dev:amd64 6.1.90-1 linux
installed linux-base 4.9 linux-base
installed openssl 3.0.11-1 openssl
config-files curl 7.88.1-10 curl
half-configured nginx 1.22.1-9 nginx
"""
UBUNTU = """\
installed linux-generic 6.8.0-40.40 linux-meta
installed linux-image-6.8.0-40-generic 6.8.0-40.40 linux-signed
installed linux-modules-6.8.0-40-generic 6.8.0-40.40 linux
installed linux-image-6.8.0-1012-aws 6.8.0-1012.13 linux-signed-aws
installed linux-aws 6.8.0-1012.13 linux-meta-aws
installed linux-modules-nvidia-535-aws 6.8.0-1012.13 linux-restricted-modules-aws
installed linux-image-6.8.0-40-realtime 6.8.0-40.40 linux-signed-realtime
installed linux-firmware 20240318 linux-firmware
"""
SUSE = """\
kernel-default 5.14.21 150500.55.1 kernel-default-5.14.21-150500.55.1.nosrc.rpm
kernel-default-base 5.14.21 150500.55.1 kernel-default-base-5.14.21-150500.55.1.src.rpm
openssh-server 8.4p1 150300.3.1 openssh-8.4p1-150300.3.1.src.rpm
openssh-clients 8.4p1 150300.3.1 openssh-8.4p1-150300.3.1.src.rpm
"""
ALPINE = """\
libssl3-3.3.1-r0 x86_64 {openssl} (Apache-2.0) [installed]
openssl-3.3.1-r0 x86_64 {openssl} (Apache-2.0) [installed]
"""

# dpkg-query and rpm print the fields their format asks for, in its order.
STAND_INS = {
    "dpkg-query": r"""#!/bin/bash
format=${2#-f=}
while read -r state name version source; do
  line=${format//'${db:Status-Status}'/$state}
  line=${line//'${binary:Package}'/$name}
  line=${line//'${Version}'/$version}
  printf "${line//'${source:Package}'/$source}"
done < "$PACKAGES"
""",
    "rpm": r"""#!/bin/bash
while read -r name version release source; do
  line=${3//'%{NAME}'/$name}
  line=${line//'%{VERSION}'/$version}
  line=${line//'%{RELEASE}'/$release}
  printf "${line//'%{SOURCERPM}'/$source}"
done < "$PACKAGES"
""",
    "apk": '#!/bin/bash\ncat "$PACKAGES"\n',
    "sudo": '#!/bin/bash\necho "$*" >> "$CHANGES"\n',
}


@pytest.fixture
def run(tmp_path):
    """Run a runbook's commands of one kind on a server with the packages of `listing`."""
    folder = tmp_path / "bin"
    folder.mkdir()
    for name, script in STAND_INS.items():
        (folder / name).write_text(script)
        (folder / name).chmod(0o755)
    listed, changes = tmp_path / "packages", tmp_path / "changes"

    def run(ecosystem, package, listing, kind=RunbookCommandKind.UPGRADE, malicious=False):
        listed.write_text(listing)
        changes.write_text("")
        found = ServerImpact(
            "web1", ecosystem, package, "1.0-1", FixStatus.AVAILABLE, "1.0-2", None, Restart.REBOOT
        )
        writer = RunbookWriter(UpgradeAnalyzer(NoUpgradeTester()))
        runbook = writer.write_for(Impact("CVE-2026-1", (found,), malicious=malicious), "web1")
        command = [c.text for c in runbook_commands(runbook) if c.kind is kind][-1]
        env = {"PATH": f"{folder}:/usr/bin:/bin", "PACKAGES": str(listed), "CHANGES": str(changes)}
        done = subprocess.run(
            ["bash", "-c", command],
            check=False,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        return done, changes.read_text().split()

    return run


@pytest.mark.parametrize(
    ("ecosystem", "package", "listing", "upgraded"),
    [
        ("Debian:12", "openssl", DEBIAN, ["openssl"]),
        # Its files are on the server, so the collector lists it too.
        ("Debian:12", "nginx", DEBIAN, ["nginx"]),
        (
            "Debian:12",
            "linux",
            DEBIAN,
            ["linux-image-6.1.0-21-amd64", "linux-image-amd64", "linux-libc-dev:amd64"],
        ),
        (
            "Debian:11",
            "linux-6.1",
            "installed linux-image-6.1-amd64 6.1.90-1 linux-signed-6.1-amd64\n" + DEBIAN,
            ["linux-image-6.1-amd64"],
        ),
        (
            "Ubuntu:24.04:LTS",
            "linux",
            UBUNTU,
            ["linux-generic", "linux-image-6.8.0-40-generic", "linux-modules-6.8.0-40-generic"],
        ),
        # With the GPU driver Ubuntu builds for each kernel.
        (
            "Ubuntu:24.04:LTS",
            "linux-aws",
            UBUNTU,
            ["linux-image-6.8.0-1012-aws", "linux-aws", "linux-modules-nvidia-535-aws"],
        ),
        ("Ubuntu:24.04:LTS", "linux-realtime", UBUNTU, ["linux-image-6.8.0-40-realtime"]),
        ("openSUSE:Leap 15.5", "kernel-default", SUSE, ["kernel-default"]),
        ("openSUSE:Leap 15.5", "openssh", SUSE, ["openssh-server", "openssh-clients"]),
        ("Alpine:v3.20", "openssl", ALPINE, ["libssl3", "openssl"]),
    ],
)
def test_the_installed_packages_of_the_source_are_upgraded_and_shown(
    run, ecosystem, package, listing, upgraded
):
    done, changed = run(ecosystem, package, listing)
    assert done.returncode == 0
    assert changed[-len(upgraded) :] == upgraded
    assert changed[-len(upgraded) - 1] in ("--only-upgrade", "update", "upgrade")
    shown, _ = run(ecosystem, package, listing, RunbookCommandKind.VERIFY)
    names = [line.split()[0] for line in shown.stdout.splitlines()]
    assert len(names) == len(upgraded)
    assert all(name.startswith(asked) for name, asked in zip(names, upgraded, strict=True))


@pytest.mark.parametrize("malicious", [False, True])
@pytest.mark.parametrize(
    ("ecosystem", "package", "listing"),
    [
        ("Debian:12", "curl", DEBIAN),
        ("Ubuntu:24.04:LTS", "linux-azure", UBUNTU),
        ("openSUSE:Leap 15.5", "curl", SUSE),
        ("Alpine:v3.20", "curl", ALPINE),
    ],
)
def test_without_an_installed_package_nothing_is_changed(
    run, ecosystem, package, listing, malicious
):
    """#236: `zypper update` and `apk upgrade` without a name upgrade the whole server."""
    kind = RunbookCommandKind.REMOVE if malicious else RunbookCommandKind.UPGRADE
    done, changed = run(ecosystem, package, listing, kind, malicious)
    assert done.returncode != 0
    assert "none is installed" in done.stderr
    assert changed == []
