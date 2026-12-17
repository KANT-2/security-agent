import asyncio
from unittest.mock import create_autospec

from agent.access import CommandResult, OperatingSystem, RootReader, SshSession, Target, commands
from agent.packages import COLLECTORS, Package
from agent.results import Unknown, UnknownReason
from agent.servers import Server

ROOTS = ("/srv", "/usr/lib")
SERVER = Server("web1", "web1.internal", "scan", "/keys/scan", "ssh-ed25519 AAAA", 22, ROOTS)
DEBIAN = OperatingSystem("debian", "12", "Debian 12", "6.1.0-21-amd64")
WEB = "/srv/web/node_modules"


def file(path, contents):
    """One package.json as find_npm_packages prints it."""
    return f"\x1e{path}\n{contents}\n\x1e\n"


SEARCH = (
    file(f"{WEB}/lodash/package.json", '{"name":"lodash","version":"4.17.20"}')
    + file(
        f"{WEB}/@babel/core/package.json",
        '{\n  "version": "7.24.0",\n  "dependencies": {"x": {"name": "fake", "version": "9.9.9"}},'
        '\n  "name": "@babel/core",\n  "description": "secret token abc123"\n}',
    )
    + file(f"{WEB}/a/node_modules/minimist/package.json", '{"name":"minimist","version":"0.0.8"}')
    + file(f"{WEB}/a/package.json", '{"name":"broken",  "version"')
    + file(f"{WEB}/workspace/package.json", '{"name":"workspace","private":true}')
    + "#searched\t/srv\n"
    + file("/usr/lib/nodejs/debian-thing/package.json", '{"name":"debian-thing","version":"1.0.0"}')
    + file("/usr/lib/node_modules/npm/package.json", '{"name":"npm","version":"10.8.2"}')
    + "#searched\t/usr/lib\n"
)


def collect(stdout, exit_code=0):
    session = create_autospec(SshSession, instance=True)
    session.run.return_value = CommandResult(exit_code, stdout, "")
    target = Target(SERVER, session, create_autospec(RootReader, instance=True))
    inventory = asyncio.run(COLLECTORS["npm"].collect(target, DEBIAN))
    return inventory, [call.args[0] for call in session.run.call_args_list]


def test_nested_packages_are_found():
    """Packages in a node_modules inside another package are included."""
    inventory, sent = collect(SEARCH)
    assert sent == [commands.find_npm_packages(ROOTS)]
    assert inventory.packages == (
        Package("npm", "@babel/core", "7.24.0", WEB),
        Package("npm", "lodash", "4.17.20", WEB),
        Package("npm", "minimist", "0.0.8", f"{WEB}/a/node_modules"),
        Package("npm", "npm", "10.8.2", "/usr/lib/node_modules"),
    )


def test_only_name_and_version_are_kept():
    """Nothing else of a package.json reaches the inventory (CHK-06)."""
    inventory, _ = collect(SEARCH)
    assert "secret" not in repr(inventory)
    assert "fake" not in repr(inventory)


def test_packages_of_the_distribution_are_left_out():
    inventory, _ = collect(SEARCH)
    assert "debian-thing" not in [p.name for p in inventory.packages]


def test_unreadable_package_files_are_counted():
    """A package.json that is not JSON may hide a package: it is not passed over in silence."""
    inventory, _ = collect(SEARCH)
    assert inventory.unknowns == (
        Unknown("npm packages", UnknownReason.INCOMPLETE, "1 package.json files could not be read"),
    )


def test_places_not_searched_in_time_are_reported():
    cut = SEARCH[: SEARCH.index("#searched\t/srv")]
    inventory, _ = collect(cut, exit_code=124)
    assert len(inventory.packages) == 3
    assert (
        Unknown("npm packages in /srv", UnknownReason.INCOMPLETE, "not searched within 5 minutes")
        in inventory.unknowns
    )
