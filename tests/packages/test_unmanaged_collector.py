import asyncio
from unittest.mock import create_autospec

import pytest

from agent.access import CommandResult, OperatingSystem, RootReader, SshSession, Target, commands
from agent.packages import COLLECTORS, collectors_for
from agent.results import Unknown, UnknownError, UnknownReason
from agent.servers import Server

SERVER = Server("web1", "web1.internal", "scan", "/keys/scan", "ssh-ed25519 AAAA")
DEBIAN = OperatingSystem("debian", "12", "Debian 12", "6.1.0-21-amd64")

LISTING = """\
unmanaged\t/opt/app
unmanaged\t/opt/tomcat
unmanaged\t/usr/local/bin/node
containers\t/var/lib/docker
containers\t/run/containerd/containerd.sock
containers\t/somewhere/else
snap\tcore22_1122.snap
snap\tlxd_29351.snap
snap\tcore22_1380.snap
flatpak\torg.mozilla.firefox
nonsense line
"""


def collect(stdout, exit_code=0):
    session = create_autospec(SshSession, instance=True)
    session.run.return_value = CommandResult(exit_code, stdout, "")
    target = Target(SERVER, session, create_autospec(RootReader, instance=True))
    inventory = asyncio.run(COLLECTORS["unmanaged"].collect(target, DEBIAN))
    return inventory, [call.args[0] for call in session.run.call_args_list]


def test_software_outside_package_managers_is_listed_as_not_covered():
    """One entry for each kind, names only, and no package to match (CHK-07)."""
    inventory, sent = collect(LISTING)
    assert sent == [commands.list_unmanaged_software()]
    assert inventory.packages == ()
    assert inventory.unknowns == (
        Unknown("containers and images", UnknownReason.NOT_COVERED, "Docker, containerd"),
        Unknown("flatpak apps", UnknownReason.NOT_COVERED, "org.mozilla.firefox"),
        Unknown("snap packages", UnknownReason.NOT_COVERED, "core22, lxd"),
        Unknown(
            "software outside package managers",
            UnknownReason.NOT_COVERED,
            "/opt/app, /opt/tomcat, /usr/local/bin/node",
        ),
    )


def test_nothing_found_reports_nothing():
    inventory, _ = collect("")
    assert inventory.unknowns == ()


def test_failed_listing_is_unknown():
    """Whether anything is outside the package managers is then not known (CHK-04)."""
    with pytest.raises(UnknownError) as raised:
        collect("", exit_code=124)
    assert raised.value.unknown == Unknown(
        "Software outside package managers",
        UnknownReason.COLLECTION_FAILED,
        "the listing exited with 124",
    )


def test_it_runs_on_every_distribution():
    for distro in ("debian", "rhel", "alpine", "arch"):
        system = OperatingSystem(distro, "1", distro, "6.1.0")
        assert COLLECTORS["unmanaged"] in collectors_for(system)


def test_listing_only_reads_names():
    """No file is read or changed: the script lists, tests and asks package managers (SEC-01)."""
    script = commands.list_unmanaged_software().arguments[2]
    for forbidden in ("cat ", "head ", "tail ", " > ", ">>", "rm ", "mv ", "cp ", "chmod", "tee "):
        assert forbidden not in script.replace(">/dev/null", "")
