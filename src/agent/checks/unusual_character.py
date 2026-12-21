import re
import unicodedata
from dataclasses import dataclass
from typing import Self

# A text, or a comment to the end of its line. A "//" in a text starts no comment.
_TEXT_OR_COMMENT = re.compile(r'("[^"\n]*")|//[^\n]*')


@dataclass(frozen=True)
class UnusualCharacter:
    """A character outside ASCII in a part of a check that takes part in its verdict (SRV-04).

    Many letters look the same as an ASCII one: a text with one never equals the value it seems to
    name, and the check then says a server is fine. The administrator is told of each. Those in
    comments are left out, as they change nothing.
    """

    line: int
    character: str
    code: str
    name: str

    @classmethod
    def find_in(cls, source: str) -> list[Self]:
        """Return each such character once per line, in the order of the source."""
        judged = _TEXT_OR_COMMENT.sub(lambda match: match[1] or "", source)
        return [
            cls(number, c, f"U+{ord(c):04X}", unicodedata.name(c, "no name"))
            for number, line in enumerate(judged.split("\n"), start=1)
            for c in dict.fromkeys(line)
            if not c.isascii()
        ]
