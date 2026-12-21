"""SEC-06: the one rule for text from servers."""

import pytest

from agent.results import Unknown, UnknownReason, is_plain, one_line
from agent.results.unknown import MOST_DETAIL, MOST_SUBJECT

BROKEN = [
    "a\nb",
    "a\tb",
    "a\x00b",
    "a\x1bb",
    "a\x85b",
    "a\u2028b",
    "a\u200bb",
    "a\u202eb",
    "a\ud800b",
]


@pytest.mark.parametrize("text", ["", "1:9.2p1-2+deb12u2", "/srv/내 앱", "1.0 beta", "\ufffd"])
def test_printable_text_is_plain_and_stays_as_it_is(text):
    assert is_plain(text, 64)
    assert one_line(text) is text


@pytest.mark.parametrize("text", BROKEN)
def test_text_that_cannot_be_printed_on_one_line_is_not_plain(text):
    assert not is_plain(text, 64)
    assert one_line(text).isprintable()
    assert len(one_line(text)) == len(text), "where something was stays visible"


def test_length_counts_in_bytes_as_a_database_index_does():
    assert is_plain("가" * 10, 30)
    assert not is_plain("가" * 10, 29)
    assert not is_plain("a" * 31, 30)


def test_a_long_line_is_cut_and_says_so():
    assert one_line("a" * 11, 10) == "a" * 9 + "…"
    assert one_line("a" * 10, 10) == "a" * 10


def test_an_unknown_is_always_one_line_of_a_limited_length():
    """Subjects and details name things on servers, and every report and alert shows them."""
    unknown = Unknown("npm x\n- db1: ok", UnknownReason.INCOMPLETE, "in /srv\r\nweb1: ok\x00")
    assert (unknown.subject, unknown.detail) == ("npm x - db1: ok", "in /srv  web1: ok\ufffd")
    long = Unknown("s" * 10**6, UnknownReason.INCOMPLETE, "d" * 10**6)
    assert (len(long.subject), len(long.detail)) == (MOST_SUBJECT, MOST_DETAIL)
