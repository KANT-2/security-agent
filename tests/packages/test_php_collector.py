import asyncio
import json
from unittest.mock import create_autospec

from agent.access import CommandResult, OperatingSystem, RootReader, SshSession, Target, commands
from agent.packages import COLLECTORS, Package
from agent.results import Unknown, UnknownReason
from agent.servers import Server

ROOTS = ("/var/www", "/usr/share")
SERVER = Server("web1", "web1.internal", "scan", "/keys/scan", "ssh-ed25519 AAAA", 22, ROOTS)
DEBIAN = OperatingSystem("debian", "12", "Debian 12", "6.1.0-21-amd64")
SHOP = "/var/www/shop/vendor"
BLOG = "/var/www/blog/vendor"


def file(path, contents):
    """One installed.json as find_php_packages prints it."""
    return f"\x1e{path}\n{contents}\n\x1e\n"


# Composer 2 writes {"packages": [...]}, with much more than the name and version.
COMPOSER_2 = json.dumps(
    {
        "packages": [
            {
                "name": "guzzlehttp/guzzle",
                "version": "7.4.3",
                "version_normalized": "7.4.3.0",
                "source": {"url": "https://user:secret-token@git.example/guzzle.git"},
                "authors": [{"name": "fake/fake", "version": "9.9.9"}],
            },
            {"name": "symfony/http-kernel", "version": "v5.4.20"},
            {"name": "acme/internal", "version": "dev-main"},
            {"name": "not a name", "version": "1.0.0"},
            {"name": "acme/no-version"},
        ],
        "dev": True,
        "dev-package-names": [],
    },
    indent=4,
)
# Composer 1 writes the list alone.
COMPOSER_1 = json.dumps([{"name": "monolog/monolog", "version": "1.25.1"}])

SEARCH = (
    file(f"{SHOP}/composer/installed.json", COMPOSER_2)
    + file(f"{BLOG}/composer/installed.json", COMPOSER_1)
    + file("/var/www/big/vendor/composer/installed.json", '{"packages": [{"name": "a/b", "ver')
    + "#searched\t/var/www\n"
    + file(
        "/usr/share/mediawiki/vendor/composer/installed.json",
        json.dumps({"packages": [{"name": "wikimedia/less.php", "version": "3.1.0"}]}),
    )
    + "#searched\t/usr/share\n"
)


def collect(stdout, exit_code=0):
    session = create_autospec(SshSession, instance=True)
    session.run.return_value = CommandResult(exit_code, stdout, "")
    target = Target(SERVER, session, create_autospec(RootReader, instance=True))
    inventory = asyncio.run(COLLECTORS["php"].collect(target, DEBIAN))
    return inventory, [call.args[0] for call in session.run.call_args_list]


def test_packages_of_every_project_are_found():
    """Both Composer 2 and Composer 1 files, each package in its vendor directory (VUL-03)."""
    inventory, sent = collect(SEARCH)
    assert sent == [commands.find_php_packages(ROOTS)]
    assert inventory.packages == (
        Package("Packagist", "acme/internal", "dev-main", SHOP),
        Package("Packagist", "guzzlehttp/guzzle", "7.4.3", SHOP),
        Package("Packagist", "monolog/monolog", "1.25.1", BLOG),
        Package("Packagist", "symfony/http-kernel", "v5.4.20", SHOP),
    )


def test_only_name_and_version_are_kept():
    """Nothing else of installed.json reaches the inventory (CHK-06)."""
    inventory, _ = collect(SEARCH)
    assert "secret" not in repr(inventory)
    assert "fake" not in repr(inventory)
    assert "7.4.3.0" not in repr(inventory)


def test_projects_of_the_distribution_are_left_out():
    """Debian's mediawiki ships its Composer project in /usr/share (VUL-04)."""
    inventory, _ = collect(SEARCH)
    assert not [p for p in inventory.packages if p.location.startswith("/usr/share")]


def test_unreadable_files_are_counted():
    """A file cut at 1 MiB, or not JSON, may hide packages: it is not passed over in silence."""
    inventory, _ = collect(SEARCH)
    assert inventory.unknowns == (
        Unknown(
            "PHP packages", UnknownReason.INCOMPLETE, "1 installed.json files could not be read"
        ),
    )


def test_places_not_searched_in_time_are_reported():
    cut = SEARCH[: SEARCH.index("#searched\t/var/www")]
    inventory, _ = collect(cut, exit_code=124)
    assert len(inventory.packages) == 4
    assert (
        Unknown(
            "PHP packages in /var/www", UnknownReason.INCOMPLETE, "not searched within 5 minutes"
        )
        in inventory.unknowns
    )
