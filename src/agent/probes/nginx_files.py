import posixpath
from collections.abc import Mapping
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Self

from agent.access import SshSession, commands
from agent.results import UnknownError, UnknownReason

SUBJECT = "nginx settings"

# The script exits so if there is no nginx.conf.
NO_SETTINGS = 3


@dataclass(frozen=True)
class NginxFiles:
    """The files of nginx's settings on a server, by path (CHK-01).

    `texts` is None for a file that is there but was not read. `listed` tells whether every name
    is known: without it, no pattern can tell all it includes. The texts must not leave the probe
    (CHK-06).
    """

    texts: Mapping[str, str | None]
    listed: bool = True

    @classmethod
    async def read(cls, session: SshSession) -> Self:
        """Read them. Raises UnknownError if there are none where nginx has them."""
        result = await session.run(commands.nginx_files())
        if result.exit_code == NO_SETTINGS:
            raise UnknownError(
                SUBJECT, UnknownReason.NOT_COLLECTED, f"there is no {commands.NGINX_CONF}"
            )
        if result.exit_code != 0:
            raise UnknownError(SUBJECT, UnknownReason.COLLECTION_FAILED, "they were not read")
        return cls.parse(result.stdout)

    @classmethod
    def parse(cls, output: str) -> Self:
        """Read the output of commands.nginx_files. Raises UnknownError if it is not that."""
        before, *parts = output.split("\x1e")
        texts: dict[str, str | None] = {}
        listed = True
        for part in parts:
            head, _, text = part.partition("\n")
            if head == "!":
                listed = False
            elif head[:1] in ("+", "-") and head[1:2] == "/":
                texts[head[1:]] = text if head[0] == "+" else None
            else:
                before = head or "?"
        if before:
            detail = "unexpected output"
            raise UnknownError(SUBJECT, UnknownReason.COLLECTION_FAILED, detail)
        return cls(texts, listed)

    def included(self, name: str) -> tuple[list[str], bool]:
        """The texts an `include` of `name` brings, in nginx's order, and whether they are all.

        A name is below the folder of nginx.conf unless it begins with /. With `*`, `?` or `[` it
        is a pattern, which may bring nothing. A file outside the places read is not among them.
        """
        path = posixpath.normpath(posixpath.join(posixpath.dirname(commands.NGINX_CONF), name))
        if not any(mark in path for mark in "*?["):
            text = self.texts.get(path)
            return ([] if text is None else [text]), text is not None
        found = [self.texts[each] for each in sorted(self.texts) if _matches(each, path)]
        read = [text for text in found if text is not None]
        folder = posixpath.dirname(path) + "/"
        known = self.listed and any(
            folder.startswith(f"{place}/")
            and folder.count("/") - place.count("/") <= commands.NGINX_DEPTH
            for place in commands.NGINX_PLACES
        )
        return read, known and len(read) == len(found)


def _matches(path: str, pattern: str) -> bool:
    """Whether glob(3) finds the path: a star stays in its folder and passes over dot files."""
    names, wanted = path.split("/"), pattern.split("/")
    return len(names) == len(wanted) and all(
        fnmatchcase(name, want) and (want.startswith(".") or not name.startswith("."))
        for name, want in zip(names, wanted, strict=True)
    )
