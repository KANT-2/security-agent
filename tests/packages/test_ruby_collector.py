import asyncio
from unittest.mock import create_autospec

import pytest

from agent.access import CommandResult, OperatingSystem, RootReader, SshSession, Target, commands
from agent.packages import COLLECTORS, Package
from agent.results import Unknown, UnknownError, UnknownReason
from agent.servers import Server

ROOTS = ("/srv", "/home", "/usr/local", "/usr/lib")
SERVER = Server("web1", "web1.internal", "scan", "/keys/scan", "ssh-ed25519 AAAA", 22, ROOTS)
ALPINE = OperatingSystem("alpine", "3.20.3", "Alpine Linux v3.20", "6.6.31-0-lts")

APP = "/srv/app/vendor/bundle/ruby/3.2.0"
API = "/srv/api/vendor/bundle/ruby/3.2.0"
RBENV = "/home/deploy/.rbenv/versions/3.2.2/lib/ruby/gems/3.2.0"
SYSTEM = "/usr/lib/ruby/gems/3.3.0"

# What find_ruby_packages prints, as it printed it for a test tree.
SEARCH = f"""\
{APP}/specifications/nokogiri-1.15.4-x86_64-linux.gemspec
{APP}/specifications/rack-2.2.8.gemspec
{APP}/specifications/aws-sdk-s3-1.136.0.gemspec
{APP}/specifications/concurrent-ruby-1.2.2.gemspec
{APP}/specifications/rails-html-sanitizer-1.6.0.rc1.gemspec
{API}/specifications/rack-3.0.8.gemspec
{API}/specifications/ffi-1.16.3-x86_64-linux-gnu.gemspec
{API}/specifications/json-2.7.1-java.gemspec
{API}/specifications/foo-1-2.0.gemspec
{API}/specifications/extra/notes.gemspec
#searched\t/srv
{RBENV}/specifications/default/uri-0.12.1.gemspec
{RBENV}/specifications/sqlite3-1.6.9-arm64-darwin-22.gemspec
find: '/home/bob': Permission denied
#searched\t/home
#searched\t/usr/local
{SYSTEM}/specifications/default/json-2.7.1.gemspec\t
{SYSTEM}/specifications/rake-13.1.0.gemspec\t
{SYSTEM}/specifications/sinatra-3.1.0.gemspec\tcache
/usr/lib/x86_64-linux-gnu/rubygems-integration/3.1.0/specifications/nokogiri-1.13.10.gemspec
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
    inventory = asyncio.run(COLLECTORS["ruby"].collect(target, ALPINE))
    return inventory, [call.args[0] for call in session.run.call_args_list]


def test_versions_in_every_gem_home_are_found():
    """Two Bundler vendor/bundle trees with different versions give two packages (VUL-03)."""
    inventory, sent = collect(SEARCH)
    assert sent == [commands.find_ruby_packages(ROOTS)]
    assert [p for p in inventory.packages if p.name == "rack"] == [
        Package("RubyGems", "rack", "2.2.8", APP),
        Package("RubyGems", "rack", "3.0.8", API),
    ]


def test_names_and_versions_come_from_file_names():
    """Names may hold hyphens and digits, and a platform may follow the version."""
    inventory, _ = collect(SEARCH)
    assert [(p.name, p.version) for p in inventory.packages] == [
        ("aws-sdk-s3", "1.136.0"),
        ("concurrent-ruby", "1.2.2"),
        ("ffi", "1.16.3"),
        ("foo-1", "2.0"),
        ("json", "2.7.1"),
        ("nokogiri", "1.15.4"),
        ("rack", "2.2.8"),
        ("rack", "3.0.8"),
        ("rails-html-sanitizer", "1.6.0.rc1"),
        ("sinatra", "3.1.0"),
        ("sqlite3", "1.6.9"),
        ("uri", "0.12.1"),
    ]


def test_a_ruby_of_its_own_counts_with_its_default_gems():
    """A Ruby built from source or by rbenv ships default gems the distribution does not."""
    inventory, _ = collect(SEARCH)
    assert Package("RubyGems", "uri", "0.12.1", RBENV) in inventory.packages


def test_gems_of_the_distribution_are_left_out():
    """Debian's ruby-* packages, and the gems of the distribution's Ruby (VUL-04).

    On Alpine `gem install` installs among them: those keep their .gem file in the cache.
    """
    inventory, _ = collect(SEARCH)
    assert {(p.name, p.location) for p in inventory.packages if p.location == SYSTEM} == {
        ("sinatra", SYSTEM)
    }
    assert not [p for p in inventory.packages if p.version == "1.13.10"]


def test_places_not_searched_in_time_and_unreadable_directories_are_reported():
    cut = SEARCH[: SEARCH.index("#searched\t/srv")]
    inventory, _ = collect(cut, exit_code=124)
    assert len(inventory.packages) == 9
    assert inventory.unknowns == tuple(
        Unknown(f"Ruby gems in {root}", UnknownReason.INCOMPLETE, "not searched within 5 minutes")
        for root in ROOTS
    )
    inventory, _ = collect(SEARCH)
    assert inventory.unknowns == (
        Unknown(
            "Ruby gems",
            UnknownReason.PERMISSION_DENIED,
            "the scan account may not read /home/bob, so libraries there are not checked",
        ),
    )


def test_search_that_could_not_start_is_unknown():
    with pytest.raises(UnknownError) as raised:
        collect("", exit_code=127)
    assert raised.value.unknown == Unknown(
        "Ruby gems", UnknownReason.COLLECTION_FAILED, "the search exited with 127"
    )
