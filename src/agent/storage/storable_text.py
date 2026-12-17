import re

# PostgreSQL text cannot hold NUL, and UTF-8 cannot hold half of a surrogate pair, yet a Python
# string can carry either: a model can write them, for example as \u0000 in a tool call's JSON,
# and an OSV record's JSON can hold them in its summary or aliases, NUL also in its id and package
# name. Kept as they are, they would make saving or sending the text fail, so each becomes U+FFFD,
# one character for one. The classification history (#65) and the event record (#63) keep text so.
_UNSTORABLE = re.compile("[\x00\ud800-\udfff]")


def storable_text(text: str) -> str:
    """The text with each NUL and lone surrogate replaced by U+FFFD, so it can be saved and sent.

    Any other text comes back unchanged, so a question about a usual record keeps its
    fingerprint (#65).
    """
    return _UNSTORABLE.sub("\ufffd", text)
