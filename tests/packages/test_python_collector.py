import asyncio
from unittest.mock import create_autospec

import pytest

from agent.access import CommandResult, OperatingSystem, RootReader, SshSession, Target, commands
from agent.packages import COLLECTORS, Package
from agent.results import Unknown, UnknownError, UnknownReason
from agent.servers import Server

ROOTS = ("/opt", "/srv", "/home", "/usr/lib")
SERVER = Server("web1", "web1.internal", "scan", "/keys/scan", "ssh-ed25519 AAAA", 22, ROOTS)
DEBIAN = OperatingSystem("debian", "12", "Debian 12", "6.1.0-21-amd64")

APP = "/opt/app/venv/lib/python3.11/site-packages"
API = "/opt/api/.venv/lib/python3.12/site-packages"

# What find_python_packages prints, as it printed it for a test tree.
SEARCH = f"""\
{APP}/requests-2.19.1.dist-info
{APP}/PyYAML-6.0.1.dist-info
{API}/requests-2.31.0.dist-info
{API}/zope.interface-6.4.dist-info
/opt/old/lib/python2.7/site-packages/simplejson-3.8.0-py2.7.egg-info
/opt/dev/myapp.egg-info
#searched\t/opt
#searched\t/srv
find: '/home/bob': Permission denied
find: '/home/carol/.cache': Permission denied
find: '/home/dave/tmp/gone': No such file or directory
#network\t/home/shared
#searched\t/home
/usr/lib/python3/dist-packages/requests-2.28.1.egg-info\t
/usr/lib/python3/dist-packages/certifi-2022.9.24.dist-info\tdebian
/usr/lib/python3.12/site-packages/Jinja2-3.1.4.dist-info\tpip
#searched\t/usr/lib
"""


def no_root():
    """A server without the sudo rule for looking into folders the scan account cannot read."""
    reader = create_autospec(RootReader, instance=True)
    reader.run.side_effect = UnknownError(
        "library names", UnknownReason.ROOT_REQUIRED, "no sudo rule"
    )
    return reader


def collect(stdout, exit_code=0):
    session = create_autospec(SshSession, instance=True)
    session.run.return_value = CommandResult(exit_code, stdout, "")
    target = Target(SERVER, session, no_root())
    inventory = asyncio.run(COLLECTORS["python"].collect(target, DEBIAN))
    return inventory, [call.args[0] for call in session.run.call_args_list]


def test_versions_in_every_virtual_environment_are_found():
    """Two environments with different versions give two packages with their locations."""
    inventory, sent = collect(SEARCH)
    assert sent == [commands.find_python_packages(ROOTS)]
    assert [p for p in inventory.packages if p.name == "requests"] == [
        Package("PyPI", "requests", "2.19.1", APP),
        Package("PyPI", "requests", "2.31.0", API),
    ]


def test_names_and_versions_come_from_folder_names():
    """Old egg-info folders carry the Python version, and a project in development has none."""
    inventory, _ = collect(SEARCH)
    assert [(p.name, p.version) for p in inventory.packages] == [
        ("Jinja2", "3.1.4"),
        ("PyYAML", "6.0.1"),
        ("requests", "2.19.1"),
        ("requests", "2.31.0"),
        ("simplejson", "3.8.0"),
        ("zope.interface", "6.4"),
    ]


def test_packages_of_the_distribution_are_left_out():
    """For example python3-requests on Debian. pip's among them stay (VUL-04)."""
    inventory, _ = collect(SEARCH)
    assert {p.location for p in inventory.packages if p.location.startswith("/usr/lib")} == {
        "/usr/lib/python3.12/site-packages"
    }
    assert not [p for p in inventory.packages if p.name in ("certifi",) or p.version == "2.28.1"]


def test_places_not_searched_in_time_are_reported():
    """The packages found so far are returned together with INCOMPLETE unknowns."""
    cut = SEARCH[: SEARCH.index("#searched\t/srv")] + f"{API}/flask-3.0.0.dist-info\n"
    inventory, _ = collect(cut, exit_code=124)
    assert Package("PyPI", "flask", "3.0.0", API) in inventory.packages
    assert inventory.unknowns == tuple(
        Unknown(
            f"Python packages in {root}", UnknownReason.INCOMPLETE, "not searched within 5 minutes"
        )
        for root in ("/srv", "/home", "/usr/lib")
    )


def test_directories_it_may_not_read_are_unknown_and_network_drives_are_not_covered():
    """Changes during the search, such as a deleted folder, leave nothing out (CHK-04, CHK-07)."""
    inventory, _ = collect(SEARCH)
    assert inventory.unknowns == (
        Unknown(
            "Python packages",
            UnknownReason.PERMISSION_DENIED,
            "the scan account may not read /home/bob, /home/carol/.cache,"
            " so libraries there are not checked",
        ),
        Unknown("Python packages on network drives", UnknownReason.NOT_COVERED, "/home/shared"),
    )


def test_many_unreadable_directories_are_counted():
    denied = "".join(f"find: '/home/user{n:02}': Permission denied\n" for n in range(12))
    inventory, _ = collect(denied + "".join(f"#searched\t{root}\n" for root in ROOTS))
    [unknown] = inventory.unknowns
    assert "/home/user09 and 2 more, so libraries there are not checked" in unknown.detail


def test_other_errors_of_find_are_incomplete():
    stdout = "find: unknown predicate `-xdev'\n" + "".join(f"#searched\t{r}\n" for r in ROOTS)
    inventory, _ = collect(stdout)
    assert inventory.unknowns == (
        Unknown(
            "Python packages", UnknownReason.INCOMPLETE, "find failed: unknown predicate `-xdev'"
        ),
    )


def test_search_that_could_not_start_is_unknown():
    """For example without timeout or nice on the server."""
    with pytest.raises(UnknownError) as raised:
        collect("", exit_code=127)
    assert raised.value.unknown == Unknown(
        "Python packages", UnknownReason.COLLECTION_FAILED, "the search exited with 127"
    )
