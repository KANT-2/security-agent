"""SRV-04: characters that may pass for others are named to the administrator who reads a check."""

import pytest

from agent.checks import UnusualCharacter

# Cyrillic letters that look like the Latin e, o and a.
IE, O, A = "\u0435", "\u043e", "\u0430"


def test_a_letter_that_looks_like_another_is_named_with_its_line():
    source = f'let who = fact("owner");\nwho != "r{O}ot" && who != "r{O}{O}t{IE}r"'
    assert UnusualCharacter.find_in(source) == [
        UnusualCharacter(2, O, "U+043E", "CYRILLIC SMALL LETTER O"),
        UnusualCharacter(2, IE, "U+0435", "CYRILLIC SMALL LETTER IE"),
    ]


@pytest.mark.parametrize(
    "source",
    [
        'fact("owner") != "root"',
        '// 소유자는 root여야 한다.\nfact("owner") != "root" // 끝',
        f'fact("owner") != "root" // "{A}"',
    ],
)
def test_ascii_and_comments_are_left_out(source):
    assert UnusualCharacter.find_in(source) == []


def test_two_slashes_in_a_text_start_no_comment():
    [found] = UnusualCharacter.find_in(f'fact("url") == "http://{A}.example"')
    assert (found.line, found.character) == (1, A)
