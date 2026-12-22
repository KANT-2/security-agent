"""Version order of Maven artifacts, as Maven 3.9's ComparableVersion defines it.

A port of org.apache.maven.artifact.versioning.ComparableVersion (maven-artifact 3.9.9). A version
is split at dots, hyphens and where digits and letters meet. A hyphen, and a change between
digits and letters, starts a sublist. Numbers are kept as numbers, words as qualifiers in the
order alpha < beta < milestone < rc = cr < snapshot < "" = ga = final = release < sp, and other
words after these, in alphabetical order. Zeros, empty qualifiers and empty sublists at the end
of a list do not count, so 1 = 1.0 = 1-0 = 1-ga.
"""

from itertools import zip_longest

_QUALIFIERS = ("alpha", "beta", "milestone", "rc", "snapshot", "", "sp")
_ALIASES = {"ga": "", "final": "", "release": "", "cr": "rc"}
# A one-letter qualifier followed by a number: 1a1 is 1-alpha-1.
_SHORT = {"a": "alpha", "b": "beta", "m": "milestone"}
_RELEASE = str(_QUALIFIERS.index(""))
# How many sublists a version may open. Each takes a hyphen or a change between digits and
# letters; real versions open a few. Maven's own code recurses as deep, and Python's stack has a
# limit, so a version built to nest deeper is refused.
_DEEPEST = 100

# How many digits Maven keeps in an int and a long item; longer numbers are BigInteger items.
_INT_DIGITS = 9
_LONG_DIGITS = 18

# A number as (kind, value), a qualifier, or a list of items. The kind is 0, 1 or 2 for Maven's
# int, long and BigInteger items, which compare by kind first.
_Number = tuple[int, int]
_Item = _Number | str | list
_ZERO: _Number = (0, 0)


def compare_maven(first: str, second: str) -> int:
    """Negative if the first version is older, 0 if they are equal, positive if newer.

    Maven takes any text for a version. Raises ValueError only for an empty one, or one that
    nests deeper than any real version.
    """
    return _sign(_compare(_parse(first), _parse(second)))


def _parse(version: str) -> list[_Item]:
    """ComparableVersion.parseVersion: the version as nested lists of numbers and qualifiers."""
    if not version:
        raise ValueError("Not a Maven version: ''")
    text = version.lower()
    items: list[_Item] = []
    current = items
    stack = [items]

    def open_list() -> None:
        nonlocal current
        if len(stack) > _DEEPEST:
            raise ValueError(f"Not a Maven version: {version[:40]!r}...")
        nested: list[_Item] = []
        current.append(nested)
        current = nested
        stack.append(nested)

    digit = False
    start = 0
    for index, character in enumerate(text):
        if character == ".":
            current.append(_ZERO if index == start else _item(digit, text[start:index]))
            start = index + 1
        elif character == "-":
            current.append(_ZERO if index == start else _item(digit, text[start:index]))
            start = index + 1
            open_list()
        elif character.isdecimal():
            if not digit and index > start:
                # 1.0.0.X1 < 1.0.0-X2: .X is read as -X for any qualifier X (MNG-7644).
                if current:
                    open_list()
                current.append(_qualifier(text[start:index], followed_by_digit=True))
                start = index
                open_list()
            digit = True
        else:
            if digit and index > start:
                current.append(_item(True, text[start:index]))
                start = index
                open_list()
            digit = False
    if len(text) > start:
        if not digit and current:
            open_list()
        current.append(_item(digit, text[start:]))
    # The innermost lists first, so an outer list sees which of its sublists became empty.
    for nested in reversed(stack):
        _normalize(nested)
    return items


def _item(digit: bool, text: str) -> _Item:
    """ComparableVersion.parseItem. A number's kind follows its digits without leading zeros, but
    Maven keeps a number of zeros alone as it is: 0000000000 is a long item, greater than 0."""
    if not digit:
        return _qualifier(text, followed_by_digit=False)
    digits = len(text.lstrip("0") or text)
    kind = 0 if digits <= _INT_DIGITS else 1 if digits <= _LONG_DIGITS else 2
    return kind, int(text)


def _qualifier(text: str, followed_by_digit: bool) -> str:
    if followed_by_digit and text in _SHORT:
        text = _SHORT[text]
    return _ALIASES.get(text, text)


def _normalize(items: list[_Item]) -> None:
    """ListItem.normalize: drop zeros, release qualifiers and empty lists from the end. A sublist
    that is not empty is passed over, so 1.0-x is 1-x."""
    for index in range(len(items) - 1, -1, -1):
        item = items[index]
        if _is_null(item):
            del items[index]
        elif not isinstance(item, list):
            break


def _is_null(item: _Item) -> bool:
    if isinstance(item, list):
        return not item
    if isinstance(item, tuple):
        return item[1] == 0
    return _comparable(item) == _RELEASE


def _comparable(qualifier: str) -> str:
    """StringItem.comparableQualifier: known qualifiers by their place, others after them in
    alphabetical order. The results are compared as text, as Maven does."""
    if qualifier in _QUALIFIERS:
        return str(_QUALIFIERS.index(qualifier))
    return f"{len(_QUALIFIERS)}-{qualifier}"


def _compare(item: _Item, other: _Item | None) -> int:
    """Item.compareTo of each kind of item. `other` is None past the end of a shorter list."""
    if isinstance(item, tuple):
        if other is None:
            return 0 if item[1] == 0 else 1  # 1.0 == 1, 1.1 > 1
        if isinstance(other, tuple):
            return _text_order(item, other)  # by kind, then by value
        return 1  # 1.1 > 1-sp, 1.1 > 1-1
    if isinstance(item, str):
        if other is None:
            return _text_order(_comparable(item), _RELEASE)  # 1-rc < 1, 1-sp > 1
        if isinstance(other, str):
            return _text_order(_comparable(item), _comparable(other))
        return -1  # 1.any < 1.1, 1.any < 1-1
    if other is None:
        # Each item of the list against nothing, not only the first (MNG-6964).
        for each in item:
            if result := _compare(each, None):
                return result
        return 0
    if isinstance(other, tuple):
        return -1  # 1-1 < 1.0.x
    if isinstance(other, str):
        return 1  # 1-1 > 1-sp
    for left, right in zip_longest(item, other):
        if left is None:
            result = 0 if right is None else -_compare(right, None)
        else:
            result = _compare(left, right)
        if result:
            return result
    return 0


def _text_order(first: str | _Number, second: str | _Number) -> int:
    return (first > second) - (first < second)


def _sign(value: int) -> int:
    return (value > 0) - (value < 0)
