from collections.abc import Callable
from datetime import UTC, datetime

from agent.access import (
    NOT_ALLOWED,
    OperatingSystem,
    RootGrantStore,
    RootReader,
    RootRequest,
    SshSession,
    Target,
)
from agent.packages import Inventory, Package, collectors_for
from agent.probes import FactCatalog, FactSpec, Value, get_probe
from agent.results import Unknown, UnknownError, UnknownReason
from agent.servers import Server
from agent.snapshots.snapshot import Snapshot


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
        specs = self.catalog.all()
        try:
            async with self.open_session(server) as session:
                system = await OperatingSystem.detect(session)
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
        return Snapshot(server.name, collected_at, system, inventory, facts, missing)

    def root_requests(self, snapshot: Snapshot) -> list[RootRequest]:
        """The files of a snapshot that were not read for want of the user's leave (SRV-05).

        Only files the user has no decision on are given: a spent ONCE asks again, a DENY does
        not. Files of a server without the read helper are left out, as no decision would let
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
        packages: list[Package] = []
        unknowns: list[Unknown] = []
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
                packages.extend(found.packages)
                unknowns.extend(found.unknowns)
                if found.kernels is not None:
                    kernels = (kernels or set()) | set(found.kernels)
        installed = tuple(sorted(kernels)) if kernels is not None else None
        return Inventory(tuple(packages), tuple(unknowns), installed)

    async def _facts(
        self, target: Target, specs: list[FactSpec]
    ) -> tuple[dict[str, Value], dict[str, Unknown]]:
        """Read each fact on its own: one that fails is missing, and the others are still read.

        Values of another shape than the catalog promises are dropped, so text a parser should have
        reduced never reaches the snapshot (CHK-06). Details name the error type, never a value.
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
                if spec.accepts(value):
                    facts[spec.name] = value
                else:
                    missing[spec.name] = Unknown(spec.name, failed, f"not a {spec.type} value")
        return facts, missing
