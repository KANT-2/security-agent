"""SEC-06: what a library search printed, when names on the server are chosen to mislead."""

import pytest

from agent.packages.library_search import LibrarySearch
from agent.results import Unknown, UnknownReason

ROOTS = ("/srv",)
DONE = "#searched\t/srv\n"
SKIPPED = Unknown(
    "npm packages",
    UnknownReason.INCOMPLETE,
    "1 directories or files have names that cannot be read safely,"
    " so libraries there are not checked",
)


def test_a_name_the_search_skipped_is_unknown():
    """CHK-04: nothing is passed over in silence. The search prints no more than that it did."""
    search = LibrarySearch.parse("#skipped\n" + DONE)
    assert search.unknowns("npm packages", ROOTS, 0) == (SKIPPED,)


@pytest.mark.parametrize(
    "character", ["\u2028", "\u2029", "\x85", "\x0c", "\x1c", "\u200b", "\u202e"]
)
def test_a_line_ends_only_at_a_line_feed(character):
    """str.splitlines() breaks at most of these: the library behind the name would be lost."""
    path = f"/srv/a{character}/srv/x/requests-2.31.0.dist-info"
    search = LibrarySearch.parse(f"{path}\n{DONE}")
    assert search.found == ()
    assert search.unknowns("npm packages", ROOTS, 0) == (SKIPPED,)


@pytest.mark.parametrize("path", ["/srv/" + "a" * 256, "/srv" + "/a" * 2100])
def test_paths_longer_than_linux_allows_are_skipped(path):
    search = LibrarySearch.parse(f"{path}\n\x1e{path}\n{{}}\n\x1e\n{DONE}")
    assert (search.found, search.files, search.skipped) == ((), (), 2)


def test_a_file_of_two_roots_that_lead_to_one_folder_is_kept_once():
    printed = "\x1e/srv/www/app\ngo-unlisted\n\x1e\n"
    search = LibrarySearch.parse(f"{printed}{DONE}{printed}#searched\t/var/www\n")
    assert search.files == (("/srv/www/app", b"go-unlisted\n"),)
    assert search.searched == {"/srv", "/var/www"}


def test_names_in_any_language_are_kept():
    """A name that is not UTF-8 arrives with U+FFFD in it, and is one all the same."""
    paths = ("/srv/내 앱/x", "/srv/\ufffd\ufffd/y")
    search = LibrarySearch.parse("\n".join(paths) + "\n" + DONE)
    assert search.found == paths
    assert search.unknowns("npm packages", ROOTS, 0) == ()
