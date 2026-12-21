import re
from dataclasses import dataclass
from typing import Self

# How nginx splits its settings (ngx_conf_read_token): words apart by space, `;` or `{`, quoted
# whole or not at all, with `#` for a comment and `}` for the end of a block only where a word
# would begin, and `${` inside one.
_TOKEN = re.compile(
    r"""(?P<space>[ \t\r\n]+|\#[^\n]*)
    |(?P<mark>[;{}])
    |(?P<quoted>"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')
    |(?P<word>(?!["'])(?:\\.|\$\{|\$|[^ \t\r\n;{\\$])+)""",
    re.VERBOSE | re.DOTALL,
)
_ESCAPED = re.compile(r"""\\(["'\\trn])""")
_CONTROLS = {"t": "\t", "r": "\r", "n": "\n"}
_AFTER_QUOTED = " \t\r\n;{)"

# A block of Lua (OpenResty), whose text is code. Its braces count, but for those in comments,
# strings and long brackets such as [[ ]] and [==[ ]==].
_LUA_BLOCK = "_by_lua_block"
_LUA = re.compile(
    r"""(?:--)?\[(?P<long>=*)\[|--[^\n]*|"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'
    |(?P<brace>[{}])|[^{}\[\-"']+|[\[\-]""",
    re.VERBOSE | re.DOTALL,
)

# The most blocks inside each other. nginx's own settings go no deeper than a few.
MOST_NESTED = 50


@dataclass(frozen=True)
class NginxDirective:
    """One directive of nginx's settings, and those in its block if it has one."""

    name: str
    arguments: tuple[str, ...] = ()
    block: tuple["NginxDirective", ...] | None = None

    @classmethod
    def parse(cls, text: str) -> tuple[Self, ...]:
        """Read the directives of a file. Raises ValueError, without its text, if nginx would not
        take it."""
        # Each open block: the words that began it, and what it holds so far.
        blocks: list[tuple[list[str], list[Self]]] = [([], [])]
        words: list[str] = []
        at = 0
        while at < len(text):
            token = _TOKEN.match(text, at)
            if token is None:
                raise ValueError("a word that does not end")
            at = token.end()
            if token["space"] is not None:
                continue
            if token["mark"] is None:
                if token["quoted"] is not None:
                    if at < len(text) and text[at] not in _AFTER_QUOTED:
                        raise ValueError("text after a quoted word")
                    words.append(_unescaped(token["quoted"][1:-1]))
                else:
                    words.append(_unescaped(token["word"]))
                continue
            if token["mark"] == "}":
                blocks = cls._closed(blocks, words)
                continue
            if not words:
                raise ValueError("a directive without a name")
            if token["mark"] == ";":
                blocks[-1][1].append(cls(words[0], tuple(words[1:])))
            elif words[0].endswith(_LUA_BLOCK):
                at = _end_of_lua(text, at)
                blocks[-1][1].append(cls(words[0]))
            else:
                if len(blocks) > MOST_NESTED:
                    raise ValueError("too many blocks inside each other")
                blocks.append((words, []))
            words = []
        if words or len(blocks) != 1:
            raise ValueError("a block or a directive that does not end")
        return tuple(blocks[0][1])

    @classmethod
    def _closed(
        cls, blocks: list[tuple[list[str], list[Self]]], words: list[str]
    ) -> list[tuple[list[str], list[Self]]]:
        if words or len(blocks) == 1:
            raise ValueError("a block that ends too soon")
        *rest, (opening, held) = blocks
        rest[-1][1].append(cls(opening[0], tuple(opening[1:]), tuple(held)))
        return rest


def _unescaped(word: str) -> str:
    return _ESCAPED.sub(lambda found: _CONTROLS.get(found[1], found[1]), word)


def _end_of_lua(text: str, at: int) -> int:
    """Where the block of Lua that begins at `at` ends, after its last brace."""
    depth = 1
    while depth:
        part = _LUA.match(text, at)
        if part is None:
            raise ValueError("a block of Lua that does not end")
        at = part.end()
        if part["long"] is not None:
            end = f"]{part['long']}]"
            at = text.find(end, at) + len(end)
            if at < len(end):
                raise ValueError("a block of Lua that does not end")
        if part["brace"]:
            depth += 1 if part["brace"] == "{" else -1
    return at
