import asyncio
import json
import posixpath
import re
import zlib
from collections import defaultdict
from collections.abc import Iterator

from agent.access import CommandResult, OperatingSystem, Target, commands
from agent.packages.inventory import Inventory
from agent.packages.library_search import LibrarySearch
from agent.packages.package import Package
from agent.packages.package_collector import PackageCollector
from agent.results import Unknown, UnknownError, UnknownReason

GO = "Go"
CRATES = "crates.io"
# OSV's name for Go's standard library, which every Go program carries.
STDLIB = "stdlib"
# What find_programs prints alone for a program that does not say what it was built from, and how
# reports name such programs.
_UNLISTED = {
    b"go-unlisted": "Go programs from before Go 1.18, without a readable module list",
    b"rust-unlisted": "Rust programs without a dependency list",
    b"packed": "packed programs, whose contents cannot be read",
}
_UNREADABLE = b"unreadable"
# How many programs an entry names before it only counts the rest.
_SHOWN = 10
# The most bytes a program's list of crates may unpack to (SEC-06). A large program's is under one
# MiB.
_LONGEST_LIST = 8 * 1024 * 1024
_CRATE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,63}")
_MODULE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._~+/-]{0,255}")
# Go's own version, with what a distribution or an experiment adds after it: go1.22.7 (Red Hat
# 1.22.7-1.el9), go1.26.1-X:nodwarf5.
_GO_VERSION = re.compile(r"go(\d+)\.(\d+)(?:\.(\d+))?(?:(rc|beta)(\d+))?(?=$|[ +-])", re.ASCII)
# How `cargo install` names a program from crates.io: ripgrep 14.1.0 (registry+https://...).
_INSTALLED = re.compile(
    r"(\S+) (\S+) \((?:registry\+https://github\.com/rust-lang/crates\.io-index"
    r"|(?:registry\+)?sparse\+https://index\.crates\.io/)\)"
)


class ProgramCollector(PackageCollector):
    """The Go modules and Rust crates compiled into programs."""

    name = "programs"
    label = "Go and Rust packages"

    async def collect(self, target: Target, system: OperatingSystem) -> Inventory:
        """Search the server's library roots for Go and Rust programs (VUL-03).

        The place of a package is the program it was compiled into. Go's standard library is one of
        a Go program's packages, at the version of the Go that built it. Programs a package manager
        owns are left out: the distribution's advisories cover them (VUL-04).

        Programs that do not say what they were built from are not covered (CHK-07). Those the
        account may not read, and lists that cannot be read, are unknown (CHK-04).
        """
        roots = target.server.library_roots
        result = await target.session.run(commands.find_programs(roots))
        # In a thread, as for the other searches: a large server's output takes seconds to read.
        return await asyncio.to_thread(self._inventory, roots, result)

    def _inventory(self, roots: tuple[str, ...], result: CommandResult) -> Inventory:
        search = LibrarySearch.parse(result.stdout)
        if result.exit_code not in (0, 124) and not search.searched:
            detail = f"the search exited with {result.exit_code}"
            raise UnknownError(self.label, UnknownReason.COLLECTION_FAILED, detail)
        packages: set[Package] = set()
        unlisted: dict[bytes, list[str]] = defaultdict(list)
        broken = 0
        for path, contents in search.files:
            told = contents.strip()
            if told in _UNLISTED or told == _UNREADABLE:
                unlisted[told].append(path)
                continue
            try:
                packages.update(_packages(path, told))
            except ValueError:
                broken += 1
        unknowns = search.unknowns(self.label, roots, result.exit_code)
        if denied := unlisted.pop(_UNREADABLE, []):
            detail = f"the scan account may not read {_listed(denied)}"
            unknowns += (Unknown(self.label, UnknownReason.PERMISSION_DENIED, detail),)
        if broken:
            detail = f"{broken} lists of what programs were built from could not be read"
            unknowns += (Unknown(self.label, UnknownReason.INCOMPLETE, detail),)
        unknowns += tuple(
            Unknown(subject, UnknownReason.NOT_COVERED, _listed(unlisted[kind]))
            for kind, subject in _UNLISTED.items()
            if kind in unlisted
        )
        return Inventory(tuple(sorted(packages, key=_order)), unknowns)


def _packages(path: str, told: bytes) -> list[Package]:
    """The packages one file tells of. Raises ValueError if it cannot be read."""
    if posixpath.basename(path) == ".crates2.json":
        return list(_installed(posixpath.dirname(path), told))
    lines = told.decode(errors="replace").split("\n")
    packages: list[Package] = []
    if lines[0].startswith("go\t"):
        packages += _go(path, lines)
    for line in lines:
        kind, _, value = line.partition("\t")
        if kind == "rust":
            packages += _crates(path, value)
    return packages


def _go(path: str, lines: list[str]) -> list[Package]:
    """The standard library and the modules of a Go program.

    A module that another replaced is left out for the other. One replaced by a directory is the
    program's own code, like a program built where its source is, and neither has a version.
    """
    fields = [(*line.split("\t"), "", "")[:3] for line in lines]
    main = next((name for kind, name, _ in fields if kind == "path"), "")
    if main.startswith("cmd/") and "/pkg/tool/" in path:
        # A part of the Go toolchain, such as its compiler. Its go command stands for them all.
        return []
    modules: list[tuple[str, str]] = []
    for kind, name, version in fields[1:]:
        if kind == "=>" and modules:
            modules[-1] = (name, version)
        elif kind in ("mod", "dep"):
            modules.append((name, version))
    packages = [Package(GO, STDLIB, _go_version(fields[0][1]), path)]
    for name, version in modules:
        if version in ("", "(devel)"):
            continue
        if not _MODULE.fullmatch(name):
            raise ValueError("Not a Go module path")
        packages.append(Package(GO, name, version.removeprefix("v"), path))
    return packages


def _go_version(version: str) -> str:
    """Go's version as OSV writes it: 1.22.0 for go1.22, and 1.22.0-rc.1 for go1.22rc1."""
    found = _GO_VERSION.match(version)
    if found is None:
        raise ValueError("Not a released version of Go")
    major, minor, patch, label, number = found.groups()
    return f"{major}.{minor}.{patch or 0}" + (f"-{label}.{number}" if label else "")


def _crates(path: str, value: str) -> Iterator[Package]:
    """The crates of crates.io in a list that cargo auditable compressed into a program.

    Crates that only took part in the build are not in the program.
    """
    unpacking = zlib.decompressobj()
    try:
        contents = unpacking.decompress(bytes.fromhex(value), _LONGEST_LIST)
    except zlib.error:
        raise ValueError("Not a compressed list") from None
    if not unpacking.eof:
        raise ValueError("The list is cut or too long")
    for crate in _values(contents, "packages", list):
        if (
            isinstance(crate, dict)
            and crate.get("source") == CRATES
            and crate.get("kind") != "build"
        ):
            yield _crate(crate.get("name"), crate.get("version"), path)


def _installed(folder: str, contents: bytes) -> Iterator[Package]:
    """The programs `cargo install` put below a folder, by the names it keeps in .crates2.json."""
    for key in _values(contents, "installs", dict):
        if found := _INSTALLED.fullmatch(key):
            yield _crate(found[1], found[2], folder)


def _values(contents: bytes, key: str, kind: type) -> list | dict:
    """What a JSON object holds under a key. Raises ValueError if that is not of the kind."""
    try:
        document = json.loads(contents)
    except RecursionError:
        raise ValueError("Nested too deeply") from None
    if isinstance(document, dict) and isinstance(document.get(key), kind):
        return document[key]
    raise ValueError(f"No {key}")


def _crate(name: object, version: object, location: str) -> Package:
    if not (isinstance(name, str) and _CRATE.fullmatch(name)):
        raise ValueError("Not the name of a crate")
    if not (isinstance(version, str) and version):
        raise ValueError("A crate without a version")
    return Package(CRATES, name, version, location)


def _listed(paths: list[str]) -> str:
    paths = sorted(paths)
    rest = len(paths) - _SHOWN
    return ", ".join(paths[:_SHOWN]) + (f" and {rest} more" if rest > 0 else "")


def _order(package: Package) -> tuple[str, str, str, str]:
    return package.ecosystem, package.name, package.version, package.location or ""
