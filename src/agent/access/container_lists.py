import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Self

from agent.access import commands
from agent.access.root_reader import RootReader
from agent.access.root_request import RootRequest
from agent.results import Unknown, UnknownError, UnknownReason

# How the user's leave to read inside containers is asked and kept (SRV-05). One decision covers
# every container of the server and the commands that name them.
FACT = "containers"
SOURCE = "package lists of running containers"

# grep prints a file's path, a NUL, and the line. A path may hold line breaks and a line may not, so
# each is read to its own end: a file's name cannot pose as another container's (SEC-06).
_LINE = re.compile(r"([^\0]*)\0([^\n]*)(?:\n|\Z)")
# Where the root of a running container is below each store, and the files read of it.
_ID = r"(?P<id>[A-Za-z0-9][A-Za-z0-9_.-]{0,127})"
_FILE = (
    r"/(?P<file>var/lib/dpkg/status|(?:usr/)?lib/apk/db/installed|usr/lib/os-release"
    r"|etc/os-release)"
)
_PLACES = {
    commands.DOCKER_LAYERS: rf"/{_ID}/merged",
    commands.DOCKER_ROOTS: rf"/{_ID}",
    commands.CONTAINERD_TASKS: rf"/[A-Za-z0-9_.-]+/{_ID}/rootfs",
    commands.PODMAN_LAYERS: rf"/{_ID}/merged",
}
_NAMED = re.compile(r"([0-9a-f]{64})%([A-Za-z0-9_.,/-]{1,200})%([A-Za-z0-9_./:@-]{1,300})")
# As Docker tells a registry from the first folder of a name.
_REGISTRY = re.compile(r"^(?:localhost|[^/]*[.:][^/]*)/")
_LAYER = re.compile(
    re.escape(commands.DOCKER_MOUNTS) + r"/([0-9a-f]{64})/mount-id\0([0-9a-f]{64}(?:-init)?)"
)
_MOUNTED = re.compile(
    r"([0-9a-f]{12,64})\s+" + re.escape(commands.PODMAN_LAYERS) + r"/([0-9a-f]{64})/merged\s*"
)
# How much of an ID stands for a container without a name, as Docker shortens it.
_SHORT = 12


@dataclass(frozen=True)
class ContainerLists:
    """The lines read of the package lists of a server's running containers (CHK-07, #200).

    `files` maps each container, by the name reports give it, such as `web (nginx:1.25)`, to the
    lines kept of each of its files, by the file's path in the container. One without a package list
    has none. `failed` says why each store that has containers could not be read, `elsewhere` counts
    the overlay mounts that look like a container's root in another place, and `incomplete` tells
    that grep came to something it could not read, such as a file of a container that stopped.
    """

    files: Mapping[str, Mapping[str, tuple[str, ...]]] = field(default_factory=dict)
    failed: tuple[Unknown, ...] = ()
    elsewhere: int = 0
    incomplete: bool = False

    @staticmethod
    def request(server: str) -> RootRequest:
        """What the user decides on to let scans read them on `server` (SRV-05)."""
        return RootRequest(server, FACT, SOURCE)

    @classmethod
    async def read(cls, reader: RootReader, server: str, mounts: list[str]) -> Self:
        """Read them as root through the server's sudo rules, with the user's leave (SRV-05).

        `mounts` are the overlay mounts of the server: only stores that one of them is in are read,
        so a server without running containers uses no leave. A store without its sudo rule, or
        without the user's leave, is among `failed`, and the others are still read. A container whose
        name cannot be read goes by its ID.
        """
        request = cls.request(server)
        running = {store: _running(store, mounts) for store in commands.CONTAINER_STORES}
        known = sum(map(len, running.values()))
        roots = sum(mount.endswith(("/merged", "/rootfs")) for mount in mounts)
        files: dict[str, Mapping[str, tuple[str, ...]]] = {}
        failed = []
        incomplete = False
        for store, mounted in running.items():
            if not mounted:
                continue
            try:
                result = await reader.run(request, commands.container_packages(store))
            except UnknownError as error:
                failed.append(error.unknown)
                continue
            # 1 says that no line was found, and 2 that a file or a folder could not be read.
            if result.exit_code not in (0, 1, 2) or (result.exit_code == 2 and not result.stdout):
                detail = f"grep exited with {result.exit_code}"
                failed.append(Unknown(FACT, UnknownReason.COLLECTION_FAILED, detail))
                continue
            incomplete = incomplete or result.exit_code == 2
            found = _containers(store, result.stdout)
            names = await _names(reader, request, store)
            for container in sorted(mounted | found.keys()):
                files[names.get(container, container[:_SHORT])] = found.get(container, {})
        return cls(files, tuple(failed), max(0, roots - known), incomplete)


def _running(store: str, mounts: list[str]) -> set[str]:
    """The IDs of the containers of a store whose root is mounted."""
    place = re.compile(re.escape(store) + _PLACES[store])
    return {found["id"] for mount in mounts if (found := place.fullmatch(mount))}


def _containers(store: str, printed: str) -> dict[str, dict[str, tuple[str, ...]]]:
    """The lines of each container's files, by its ID. Other files of the names are left out."""
    place = re.compile(re.escape(store) + _PLACES[store] + _FILE)
    lines: dict[str, dict[str, list[str]]] = {}
    path, found = None, None
    for each in _LINE.finditer(printed):
        # Consecutive lines are mostly of the same file.
        if each[1] != path:
            path, found = each[1], place.fullmatch(each[1])
        if found:
            lines.setdefault(found["id"], {}).setdefault(found["file"], []).append(each[2])
    return {
        container: {file: tuple(kept) for file, kept in files.items()}
        for container, files in lines.items()
    }


async def _names(reader: RootReader, request: RootRequest, store: str) -> dict[str, str]:
    """What to call each container of a store, by the ID its root has there."""
    try:
        if store == commands.PODMAN_LAYERS:
            named = _named((await reader.run(request, commands.podman_containers())).stdout)
            mounted = (await reader.run(request, commands.podman_mounts())).stdout
            pairs = [_MOUNTED.fullmatch(line) for line in mounted.splitlines()]
            return {
                pair[2]: name
                for pair in pairs
                if pair
                for container, name in named.items()
                if container.startswith(pair[1])
            }
        if store == commands.CONTAINERD_TASKS:
            # Kubernetes keeps its names in files that hold more than names.
            return {}
        named = _named((await reader.run(request, commands.docker_containers())).stdout)
        if store == commands.DOCKER_ROOTS:
            return named
        layers = (await reader.run(request, commands.docker_layers())).stdout
        pairs = [_LAYER.fullmatch(line) for line in layers.split("\n")]
        return {pair[2]: named[pair[1]] for pair in pairs if pair and pair[1] in named}
    except UnknownError:
        # The packages were read: without a rule for the names, the IDs stand for them.
        return {}


def _named(printed: str) -> dict[str, str]:
    """`web (nginx:1.25)` for each container `docker ps` or `podman ps` printed, by its ID. The
    registry of an image is left out: it can be the address of a server (SEC-04)."""
    found = (_NAMED.fullmatch(line.strip()) for line in printed.splitlines())
    return {
        each[1]: f"{each[2].split(',')[0]} ({_REGISTRY.sub('', each[3])})" for each in found if each
    }
