import asyncio
import posixpath
import re
from collections import defaultdict
from dataclasses import replace

from agent.access import CommandResult, OperatingSystem, Target, commands
from agent.packages.inventory import Inventory
from agent.packages.library_search import LibrarySearch
from agent.packages.package import Package
from agent.packages.package_collector import PackageCollector
from agent.results import Unknown, UnknownError, UnknownReason

# A Maven groupId or artifactId, and a version, as pom.properties and file names hold them.
_COORDINATE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")
_VERSION = re.compile(r"[0-9A-Za-z_][A-Za-z0-9_.+~-]*")
# A classifier for an operating system and processor that follows the version in the names of
# native jars, such as netty-transport-native-epoll-4.1.94.Final-linux-x86_64.jar (a proposal).
_PLATFORM = re.compile(
    r"-(?:linux|osx|macos|windows|freebsd|aix|sunos)(?:-[A-Za-z][A-Za-z0-9_]*)?$", re.IGNORECASE
)
# A classifier for the JDK a jar was built for, such as json-lib-2.4-jdk15.jar (a proposal). A
# jdk part inside the artifactId, as in bcprov-jdk18on-1.76.jar, is not at the end.
_JDK = re.compile(r"-jdk[0-9]+$", re.IGNORECASE)
# Parts of a file name that start a version: a digit, and best a number with a dot. Without
# either, a release such as Guava's first ones, r09.
_NUMBER = re.compile(r"[0-9]")
_RELEASE = re.compile(r"r[0-9]+")
_DOTTED = re.compile(r"[0-9]+\.[0-9]")
_NUMBERS = re.compile(r"[0-9][0-9.]*")


class JavaCollector(PackageCollector):
    name = "java"
    label = "Java libraries"

    async def collect(self, target: Target, system: OperatingSystem) -> Inventory:
        """Search the server's library roots for Java archives and the libraries in them (VUL-03).

        A library with a pom.properties, in the archive or merged (shaded) into it, is named
        groupId:artifactId. A jar inside an archive, such as BOOT-INF/lib/log4j-core-2.14.1.jar of
        a Spring Boot application, and a jar without a pom.properties, as Gradle builds them, are
        known by their file name. The groupId of a jar inside an archive is the one of the
        pom.properties in that jar that has its artifactId, if there is exactly one. Without it,
        they are named by their artifactId alone, without a colon, and matching looks the groupId
        up in OSV's data (AdvisoryMatcher, decided 2026-12-22).

        The place of a library is the archive's path; for a jar inside an archive, the path and
        the jar's name in it, joined by !/ as Java writes such places. Archives the distribution
        installed are not read (VUL-04). Archives that could not be read, or only in part, are
        INCOMPLETE unknowns. So are all of them when the server has no unzip, which is not the
        same as software nothing here checks (decided 2026-12-22); a server without archives
        gets no such unknown.
        """
        roots = target.server.library_roots
        result = await target.session.run(commands.find_java_packages(roots))
        # In a thread: a large server's output takes seconds to read, and the web page answers
        # meanwhile.
        return await asyncio.to_thread(self._inventory, roots, result)

    def _inventory(self, roots: tuple[str, ...], result: CommandResult) -> Inventory:
        search = LibrarySearch.parse(result.stdout)
        if result.exit_code not in (0, 124) and not search.searched:
            detail = f"the search exited with {result.exit_code}"
            raise UnknownError(self.label, UnknownReason.COLLECTION_FAILED, detail)
        packages: set[Package] = set()
        states: dict[str, set[str]] = defaultdict(set)
        inner: list[tuple[str, str]] = []
        groups: dict[tuple[str, str, str], set[str]] = defaultdict(set)
        for line in search.found:
            path, *fields = line.split("\t")
            if path.startswith(commands.JAVA_DISTRIBUTION_PLACES) or not fields:
                continue
            kind, values = fields[0], fields[1:]
            if kind == "pom" and len(values) == 3:
                states[path].add("pom")
                if package := _described(path, *values):
                    packages.add(package)
            elif kind == "jar" and len(values) == 1:
                inner.append((path, values[0]))
            elif kind == "own" and len(values) == 3 and all(map(_COORDINATE.fullmatch, values[1:])):
                name, group, artifact = values
                groups[path, name, artifact].add(group)
            elif kind in ("listed", "cut", "unreadable", "nounzip") and not values:
                states[path].add(kind)
        for path, name in inner:
            if package := _named(posixpath.basename(name), f"{path}!/{name}"):
                packages.add(_grouped(package, groups.get((path, name, package.name), set())))
        # A jar without any pom.properties, as Gradle and Ant build them, by its own name.
        bare = [
            path
            for path, state in states.items()
            if path.endswith(".jar") and state & {"listed", "cut"} and "pom" not in state
        ]
        packages.update(
            package for path in bare if (package := _named(posixpath.basename(path), path))
        )
        unknowns = search.unknowns(self.label, roots, result.exit_code)
        unknowns += _unread(self.label, states)
        return Inventory(tuple(sorted(packages, key=_order)), unknowns)


def _described(path: str, group: str, artifact: str, version: str) -> Package | None:
    """The library a pom.properties in the archive at `path` describes."""
    if not (_COORDINATE.fullmatch(group) and _COORDINATE.fullmatch(artifact)):
        return None
    if not _VERSION.fullmatch(version):
        return None
    return Package("Maven", f"{group}:{artifact}", version, path)


def _named(file: str, place: str) -> Package | None:
    """The library a jar's file name tells, named by its artifactId alone, or None if the name
    tells no version, such as app.jar or myapp-SNAPSHOT.jar."""
    found = artifact_and_version(file)
    if found is None:
        return None
    return Package("Maven", found[0], found[1], place)


def _grouped(package: Package, groups: set[str]) -> Package:
    """`package`, named groupId:artifactId if its jar tells one groupId for it."""
    if len(groups) != 1:
        return package
    [group] = groups
    return replace(package, name=f"{group}:{package.name}")


def artifact_and_version(file: str) -> tuple[str, str] | None:
    """The artifactId and version in a jar's file name, as Maven names jars:
    <artifactId>-<version>[-<classifier>].jar.

    Both may hold hyphens and digits: log4j-1.2-api-2.17.1.jar is log4j-1.2-api 2.17.1, and
    guava-32.1.2-jre.jar is guava 32.1.2-jre. The version starts at the last part after a hyphen
    that is a number with a dot, or else at the last that starts with a digit; numbers just before
    it belong to it too, as in 2.0.0-20230101.123456-1. Without such a part, a last part like r09
    starts it. A classifier for an operating system or a JDK is dropped.
    """
    if not file.endswith(".jar"):
        return None
    parts = _JDK.sub("", _PLATFORM.sub("", file.removesuffix(".jar"))).split("-")
    starts = [index for index in range(1, len(parts)) if _NUMBER.match(parts[index])]
    if not starts:
        starts = [index for index in range(1, len(parts)) if _RELEASE.fullmatch(parts[index])]
    if not starts:
        return None
    dotted = [index for index in starts if _DOTTED.match(parts[index])]
    split = dotted[-1] if dotted else starts[-1]
    while split > 1 and _NUMBERS.fullmatch(parts[split - 1]):
        split -= 1
    artifact, version = "-".join(parts[:split]), "-".join(parts[split:])
    if not _COORDINATE.fullmatch(artifact) or not _VERSION.fullmatch(version):
        return None
    return artifact, version


def _unread(label: str, states: dict[str, set[str]]) -> tuple[Unknown, ...]:
    """Archives that were not read, or only in part (CHK-04)."""
    count = {kind: sum(kind in state for state in states.values()) for kind in ("cut", "nounzip")}
    unreadable = sum("unreadable" in state for state in states.values())
    unknowns = []
    if count["nounzip"]:
        detail = (
            f"unzip is not installed, so {count['nounzip']} Java archives were not read,"
            " and libraries in them are not checked"
        )
        unknowns.append(Unknown(label, UnknownReason.INCOMPLETE, detail))
    if unreadable:
        detail = f"{unreadable} Java archives could not be read"
        unknowns.append(Unknown(label, UnknownReason.INCOMPLETE, detail))
    if count["cut"]:
        detail = (
            f"{count['cut']} Java archives hold more than {commands.JAVA_ARCHIVE_ENTRIES}"
            " libraries, and the rest are not checked"
        )
        unknowns.append(Unknown(label, UnknownReason.INCOMPLETE, detail))
    return tuple(unknowns)


def _order(package: Package) -> tuple[str, str, str]:
    return package.name, package.version, package.location or ""
