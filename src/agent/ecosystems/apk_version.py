"""Alpine package versions, compared as apk-tools does (version.c)."""

from enum import IntEnum


class _Token(IntEnum):
    INVALID = -1
    DIGIT_OR_ZERO = 0
    DIGIT = 1
    LETTER = 2
    SUFFIX = 3
    SUFFIX_NO = 4
    REVISION_NO = 5
    END = 6


_PRE_SUFFIXES = ("alpha", "beta", "pre", "rc")
_POST_SUFFIXES = ("cvs", "svn", "git", "hg", "p")


def compare_apk(first: str, second: str) -> int:
    """Negative if the first version is older, 0 if equal, positive if newer.

    For example 1.0_rc1 < 1.0 < 1.0-r1 < 1.0_p1 < 1.0a < 1.0.1. Raises ValueError for a string
    that is not an Alpine version.
    """
    a, b = _Reader(first), _Reader(second)
    a_value = b_value = 0
    while a.type == b.type and a.type not in (_Token.END, _Token.INVALID) and a_value == b_value:
        a_value, b_value = a.token(), b.token()
    if _Token.INVALID in (a.type, b.type):
        raise ValueError(f"{first!r} or {second!r} is not an Alpine version")
    if a_value != b_value:
        return -1 if a_value < b_value else 1
    if a.type == b.type:
        return 0
    # The leading parts are equal: the longer version is newer, unless what follows is a
    # pre-release suffix.
    if a.type == _Token.SUFFIX and a.peek_suffix() < 0:
        return -1
    if b.type == _Token.SUFFIX and b.peek_suffix() < 0:
        return 1
    return -1 if a.type > b.type else 1


class _Reader:
    """Reads one version token by token, as apk-tools' get_token and next_token."""

    def __init__(self, version: str) -> None:
        self.text = version.strip()
        self.position = 0
        self.type = _Token.DIGIT if self.text else _Token.INVALID

    def token(self) -> int:
        text, i = self.text, self.position
        if i >= len(text):
            self.type = _Token.END
            return 0
        value = 0
        follows: _Token | None = None
        if self.type == _Token.DIGIT_OR_ZERO and text[i] == "0":
            # Leading zeros: 1.01 is older than 1.1, as in apk-tools. The last zero is left for
            # the digit token that follows.
            start = i
            while i + 1 < len(text) and text[i + 1] == "0":
                i += 1
            value, follows = -(i - start), _Token.DIGIT
        elif self.type in (
            _Token.DIGIT_OR_ZERO,
            _Token.DIGIT,
            _Token.SUFFIX_NO,
            _Token.REVISION_NO,
        ):
            while i < len(text) and text[i].isdigit():
                value = value * 10 + int(text[i])
                i += 1
        elif self.type == _Token.LETTER:
            value = ord(text[i])
            i += 1
        elif self.type == _Token.SUFFIX:
            value, length = _suffix(text[i:])
            if length == 0:
                self.type = _Token.INVALID
                return 0
            i += length
        else:
            self.type = _Token.INVALID
            return 0
        self.position = i
        if i >= len(text):
            self.type = _Token.END
        elif follows is not None:
            self.type = follows
        else:
            self._next()
        return value

    def peek_suffix(self) -> int:
        value, length = _suffix(self.text[self.position :])
        if length == 0:
            raise ValueError(f"{self.text!r} is not an Alpine version")
        return value

    def _next(self) -> None:
        text, i = self.text, self.position
        character = text[i]
        kind = _Token.INVALID
        if self.type in (_Token.DIGIT, _Token.DIGIT_OR_ZERO) and character.islower():
            kind = _Token.LETTER
        elif self.type == _Token.LETTER and character.isdigit():
            kind = _Token.DIGIT
        elif self.type == _Token.SUFFIX and character.isdigit():
            kind = _Token.SUFFIX_NO
        else:
            if character == ".":
                kind = _Token.DIGIT_OR_ZERO
            elif character == "_":
                kind = _Token.SUFFIX
            elif character == "-" and text[i + 1 : i + 2] == "r":
                kind = _Token.REVISION_NO
                i += 1
            i += 1
        allowed = (
            (kind == _Token.DIGIT_OR_ZERO and self.type == _Token.DIGIT)
            or (kind == _Token.SUFFIX and self.type == _Token.SUFFIX_NO)
            or (kind == _Token.DIGIT and self.type == _Token.LETTER)
        )
        if kind < self.type and not allowed:
            kind = _Token.INVALID
        self.position, self.type = i, kind


def _suffix(text: str) -> tuple[int, int]:
    """The value of a suffix at the start of text, and its length; length 0 if there is none."""
    for index, name in enumerate(_PRE_SUFFIXES):
        if text.startswith(name):
            return index - len(_PRE_SUFFIXES), len(name)
    for index, name in enumerate(_POST_SUFFIXES):
        if text.startswith(name):
            return index, len(name)
    return 0, 0
