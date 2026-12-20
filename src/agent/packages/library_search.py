import re
from dataclasses import dataclass

from agent.access import commands
from agent.results import Unknown, UnknownReason

# find's message for a directory it may not read, as GNU find (with LC_ALL=C) and busybox print it.
_DENIED = re.compile(r"find: '?(/.*?)'?: Permission denied")
# Messages about things that changed while find ran: nothing was left unsearched for them.
_HARMLESS = ("No such file or directory", "File system loop detected")
# How many directories an unknown names before it only counts the rest.
_SHOWN = 10
# The time limit of the whole search, in minutes, for reports.
_MINUTES = commands.LIBRARY_SEARCH_SECONDS // 60


@dataclass(frozen=True)
class LibrarySearch:
    """What a library search printed, as commands.find_python_packages, find_npm_packages and the
    other library searches describe it (VUL-03).

    - `found`: lines that name something found.
    - `files`: (path, contents) of each file the search printed. Contents must not outlive the
      collector that reads keys from them (CHK-06).
    - `searched`: roots that were searched to the end.
    - `denied`: directories find could not read.
    - `failed`: other errors of find.
    - `network`: network drives that were left out.
    """

    found: tuple[str, ...] = ()
    files: tuple[tuple[str, str], ...] = ()
    searched: frozenset[str] = frozenset()
    denied: tuple[str, ...] = ()
    failed: tuple[str, ...] = ()
    network: tuple[str, ...] = ()

    @classmethod
    def parse(cls, stdout: str) -> "LibrarySearch":
        # Files stand between two record separators, so the parts alternate: lines, file, lines.
        parts = stdout.split("\x1e")
        files = []
        for part in parts[1::2]:
            path, _, contents = part.partition("\n")
            files.append((path, contents))
        found, denied, failed, network, searched = [], [], [], [], set()
        for line in "\n".join(parts[::2]).splitlines():
            if line.startswith("#searched\t"):
                searched.add(line.partition("\t")[2])
            elif line.startswith("#network\t"):
                network.append(_printable(line.partition("\t")[2]))
            elif found_denied := _DENIED.fullmatch(line):
                denied.append(_printable(found_denied[1]))
            elif line.startswith("find: "):
                if not line.endswith(_HARMLESS):
                    failed.append(_printable(line.removeprefix("find: "))[:120])
            elif line.startswith("/"):
                found.append(line)
        return cls(
            tuple(found),
            tuple(files),
            frozenset(searched),
            tuple(sorted(set(denied))),
            tuple(failed),
            tuple(sorted(set(network))),
        )

    def unknowns(self, label: str, roots: tuple[str, ...], exit_code: int) -> tuple[Unknown, ...]:
        """What was not searched, for a collector whose reports call its packages `label`.

        Roots the search did not finish, and directories it could not read, are INCOMPLETE and
        PERMISSION_DENIED (CHK-04). Libraries may be in those directories, so they stay unknown, and
        the detail says why. Network drives were left out on purpose (CHK-07).
        """
        unknowns = []
        if exit_code == 124:
            stopped = f"not searched within {_MINUTES} minutes"
        else:
            stopped = f"the search exited with {exit_code}"
        for root in roots:
            if root not in self.searched:
                unknowns.append(Unknown(f"{label} in {root}", UnknownReason.INCOMPLETE, stopped))
        if self.denied:
            detail = (
                f"the scan account may not read {_listed(self.denied)},"
                " so libraries there are not checked"
            )
            unknowns.append(Unknown(label, UnknownReason.PERMISSION_DENIED, detail))
        if self.failed:
            detail = f"find failed: {self.failed[0]}"
            unknowns.append(Unknown(label, UnknownReason.INCOMPLETE, detail))
        if self.network:
            subject = f"{label} on network drives"
            unknowns.append(Unknown(subject, UnknownReason.NOT_COVERED, _listed(self.network)))
        return tuple(unknowns)


def _listed(paths: tuple[str, ...]) -> str:
    shown = ", ".join(paths[:_SHOWN])
    rest = len(paths) - _SHOWN
    return f"{shown} and {rest} more" if rest > 0 else shown


def _printable(text: str) -> str:
    """Servers name files: keep what reports show of them printable."""
    return "".join(character for character in text if character.isprintable())
