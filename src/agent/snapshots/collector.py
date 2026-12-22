import asyncio
from collections.abc import Callable
from datetime import UTC, datetime

from agent.access import (
    NOT_ALLOWED,
    ContainerLists,
    LoginHistory,
    OperatingSystem,
    RootDecision,
    RootGrantStore,
    RootReader,
    RootRequest,
    ServerState,
    SshdLogins,
    SshSession,
    Target,
)
from agent.packages import InstalledPackage, Inventory, OutsidePackage, Package, collectors_for
from agent.probes import FactCatalog, FactSpec, Value, get_probe
from agent.results import Unknown, UnknownError, UnknownReason, is_plain
from agent.servers import Server
from agent.snapshots.server_change import ServerChange
from agent.snapshots.server_change_kind import ServerChangeKind
from agent.snapshots.snapshot import Snapshot

# The most packages kept of one server. Large servers have tens of thousands; past it, someone may
# be filling the database and every later comparison with made-up ones (SEC-06).
MOST_PACKAGES = 200_000
# The most bytes of a kernel's release, as uname -r gives it.
LONGEST_KERNEL = 256
# The most bytes of a text in a fact, which is one value and not a file. Checks read no longer one.
LONGEST_TEXT = 4_096


class Collector:
    """The only part that reads from servers (CHK-06).

    It reads the operating system, the installed packages and the facts in the catalog, and nothing
    else. Nothing a check or the model wrote reaches a server through it.
    """

    def __init__(
        self,
        catalog: FactCatalog,
        grants: RootGrantStore,
        open_session: Callable[[Server], SshSession] = SshSession,
    ) -> None:
        self.catalog = catalog
        self.grants = grants
        self.open_session = open_session

    async def collect(self, server: Server, *, scheduled: bool = False) -> Snapshot:
        """Take a snapshot of a registered server. Anything that cannot be read is in it as unknown.

        Pass a server from ServerStore.get (SEC-02). Scheduled collections only use root grants
        that were given permanently (SRV-05). A server that cannot be reached or identified gives a
        snapshot without a system, so other servers in the same scan still get their reports.
        """
        collected_at = datetime.now(UTC)
        specs = await asyncio.to_thread(self.catalog.all)
        try:
            async with self.open_session(server) as session:
                system = await OperatingSystem.detect(session)
                # Read before the packages and facts, so a change made while collecting counts as
                # one made after the snapshot.
                state = await _state(session)
                reader = RootReader(session, self.grants, scheduled=scheduled)
                target = Target(server, session, reader)
                inventory = await self._packages(target, system)
                facts, missing = await self._facts(target, specs)
        except UnknownError as error:
            return Snapshot(
                server.name,
                collected_at,
                inventory=Inventory(unknowns=(error.unknown,)),
                missing={spec.name: error.unknown for spec in specs},
            )
        return Snapshot(server.name, collected_at, system, inventory, facts, missing, state)

    async def changed_since(self, server: Server, snapshot: Snapshot) -> ServerChange | None:
        """Why the server is to be read again, or None if `snapshot` still serves (CHK-06).

        A snapshot from before a fact was accepted has nothing about it, and a server where nothing
        changes would never be read for it. Otherwise it is whether the snapshot may no longer
        match the server. Pass a server from ServerStore.get (SEC-02). It compares the server's boot ID and package
        databases with those of the snapshot, then looks for a login session open since it was
        taken, then for a login sshd accepted since then with a key other than the agent's. The
        first sign found is the answer. What cannot be read is NOT_CONFIRMED (CHK-04). sshd's
        records are read as root through a sudo rule, with a permanent grant only, as scheduled scans
        are (SRV-05). Nothing but times and key fingerprints leaves the server.
        """
        before = snapshot.state
        if before is None:
            return ServerChange(ServerChangeKind.NOT_CONFIRMED, "the snapshot has no server state")
        known = snapshot.facts.keys() | snapshot.missing.keys()
        specs = await asyncio.to_thread(self.catalog.all)
        if new := [spec.name for spec in specs if spec.name not in known]:
            return ServerChange(ServerChangeKind.NEW_FACTS, new[0])
        # Containers are replaced without a login or a package installed on the server (#200).
        request = ContainerLists.request(server.name)
        containers = await asyncio.to_thread(self.grants.decision, request)
        if containers == RootDecision.ALWAYS:
            detail = "nothing tells whether its containers changed"
            return ServerChange(ServerChangeKind.NOT_CONFIRMED, detail)
        try:
            async with self.open_session(server) as session:
                now = await ServerState.read(session)
                if now.boot_id != before.boot_id:
                    return ServerChange(ServerChangeKind.REBOOTED)
                if now.packages_changed_at is None or before.packages_changed_at is None:
                    return ServerChange(
                        ServerChangeKind.NOT_CONFIRMED, "no package database was found"
                    )
                if now.packages_changed_at != before.packages_changed_at:
                    return ServerChange(ServerChangeKind.PACKAGES_CHANGED)
                if (await LoginHistory.read(session)).active_since(before.read_at):
                    return ServerChange(ServerChangeKind.SHELL_LOGIN)
                reader = RootReader(session, self.grants, scheduled=True)
                logins = await SshdLogins.read(reader, server.name)
                if logins.by_others_since(before.read_at, session.key_fingerprint()):
                    return ServerChange(ServerChangeKind.SHELL_LOGIN)
        except UnknownError as error:
            unknown = error.unknown
            # The subject is a name, never the address (SEC-04), and the detail is the agent's.
            detail = f"{unknown.subject}: {unknown.reason}"
            return ServerChange(
                ServerChangeKind.NOT_CONFIRMED,
                f"{detail}, {unknown.detail}" if unknown.detail else detail,
            )
        return None

    def root_requests(self, snapshot: Snapshot) -> list[RootRequest]:
        """The files of a snapshot that were not read for want of the user's leave (SRV-05).

        Only files the user has no decision on are given: a spent ONCE asks again, a DENY does
        not. Files a server has no sudo rule for are left out, as no decision would let
        them be read. Each request is built from the catalog, never from what the model wrote.
        Only files are read as root.
        """
        requests = []
        for spec in self.catalog.all():
            missing = snapshot.missing.get(spec.name)
            if spec.probe != "file" or missing is None:
                continue
            if missing.reason is not UnknownReason.ROOT_REQUIRED:
                continue
            request = RootRequest(snapshot.server, spec.name, spec.subject)
            if missing.detail == NOT_ALLOWED and self.grants.decision(request) is None:
                requests.append(request)
        return requests

    async def _packages(self, target: Target, system: OperatingSystem) -> Inventory:
        """List the packages with each collector: one that fails is unknown, the others go on.

        This is the one place where packages enter a snapshot. Names, versions and places come from
        the server, so only plain ones are kept; the others are counted as unknown, never passed
        over in silence (SEC-06, CHK-04).
        """
        packages: list[Package] = []
        unknowns: list[Unknown] = []
        outside: list[OutsidePackage] = []
        # None until the distribution's packages are read (#209).
        binaries: list[InstalledPackage] | None = None
        # None until a collector reads the installed kernels (#59).
        kernels: set[str] | None = None
        for collector in collectors_for(system):
            try:
                found = await collector.collect(target, system)
            except UnknownError as error:
                unknowns.append(error.unknown)
            except Exception as error:  # noqa: BLE001 - one collector must not end the snapshot.
                failed = UnknownReason.COLLECTION_FAILED
                unknowns.append(Unknown(type(collector).__name__, failed, type(error).__name__))
            else:
                plain = [package for package in found.packages if package.plain]
                room = MOST_PACKAGES - len(packages)
                packages.extend(plain[:room])
                unknowns.extend(found.unknowns)
                kept = [package for package in found.outside if package.plain]
                outside_room = MOST_PACKAGES - len(outside)
                outside.extend(kept[:outside_room])
                named = [k for k in found.kernels or () if is_plain(k, LONGEST_KERNEL)]
                incomplete = UnknownReason.INCOMPLETE
                left_out = len(found.packages) - len(plain) + len(found.kernels or ()) - len(named)
                left_out += len(found.outside) - len(kept)
                if left_out:
                    detail = (
                        f"{left_out} packages have a name, version or place that cannot be used"
                    )
                    unknowns.append(Unknown(collector.label, incomplete, detail))
                if len(plain) > room or len(kept) > outside_room:
                    detail = f"the server has more than {MOST_PACKAGES} packages"
                    unknowns.append(Unknown(collector.label, incomplete, detail))
                if found.binaries is not None:
                    # Those left out here are counted above already, as packages.
                    named_binaries = [each for each in found.binaries if each.plain]
                    binaries = [*(binaries or ()), *named_binaries][:MOST_PACKAGES]
                if found.kernels is not None:
                    kernels = (kernels or set()) | set(named)
        installed = tuple(sorted(kernels)) if kernels is not None else None
        return Inventory(
            tuple(packages),
            tuple(unknowns),
            installed,
            tuple(outside),
            tuple(binaries) if binaries is not None else None,
        )

    async def _facts(
        self, target: Target, specs: list[FactSpec]
    ) -> tuple[dict[str, Value], dict[str, Unknown]]:
        """Read each fact on its own: one that fails is missing, and the others are still read.

        Values of another shape than the catalog promises are dropped, so text a probe should have
        reduced never reaches the snapshot (CHK-06). So is text that is not one printable line of a
        limited length (SEC-06). Details name the error type, never a value.
        """
        # One at a time, to keep the load on the server low (SEC-03).
        facts: dict[str, Value] = {}
        missing: dict[str, Unknown] = {}
        failed = UnknownReason.COLLECTION_FAILED
        for spec in specs:
            try:
                value = await get_probe(spec.probe).read(target, spec)
            except UnknownError as error:
                missing[spec.name] = error.unknown
            except Exception as error:  # noqa: BLE001 - one fact must not end the snapshot.
                missing[spec.name] = Unknown(spec.name, failed, type(error).__name__)
            else:
                if spec.accepts(value) and _plain(value):
                    facts[spec.name] = value
                else:
                    missing[spec.name] = Unknown(spec.name, failed, f"not a {spec.type} value")
        return facts, missing


async def _state(session: SshSession) -> ServerState | None:
    """The server's state, or None if it cannot be read.

    The snapshot is then never trusted later, but everything else is still collected.
    """
    try:
        return await ServerState.read(session)
    except UnknownError:
        return None


def _plain(value: Value) -> bool:
    values = value if isinstance(value, tuple) else (value,)
    return all(is_plain(each, LONGEST_TEXT) for each in values if isinstance(each, str))
