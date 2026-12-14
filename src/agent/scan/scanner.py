import asyncio
from collections.abc import Callable, Iterable

from agent.access import OperatingSystem, RootGrantStore, RootReader, SshSession, Target
from agent.advisories import AdvisoryError, AdvisoryMatcher, AdvisoryUpdater
from agent.checks import Author, Check, CheckError, CheckLanguage
from agent.ecosystems import distro_ecosystem
from agent.packages import Inventory, Package, collectors_for
from agent.results import CheckResult, ServerReport, Status, Unknown, UnknownError, UnknownReason
from agent.scan.approval_required_error import ApprovalRequiredError
from agent.servers import ApprovalStore, Server, ServerStore


class Scanner:
    def __init__(
        self,
        servers: ServerStore,
        approvals: ApprovalStore,
        grants: RootGrantStore,
        updater: AdvisoryUpdater,
        matcher: AdvisoryMatcher,
        language: CheckLanguage | None = None,
        open_session: Callable[[Server], SshSession] = SshSession,
    ) -> None:
        self.servers = servers
        self.approvals = approvals
        self.grants = grants
        self.updater = updater
        self.matcher = matcher
        self.open_session = open_session
        self._language = language

    @property
    def language(self) -> CheckLanguage:
        if self._language is None:
            raise CheckError("The check language is not designed yet")
        return self._language

    async def scan(self, names: Iterable[str], *, scheduled: bool = False) -> list[ServerReport]:
        """Match the installed packages of registered servers against known vulnerabilities."""
        # Look up every name first, so an unknown one is rejected before any connection (SEC-02).
        servers = [self.servers.get(name) for name in names]
        inventories = await asyncio.gather(*(self._collect(s, scheduled) for s in servers))

        outdated: tuple[Unknown, ...] = ()
        try:
            await self.updater.update({p.ecosystem for i in inventories for p in i.packages})
        except AdvisoryError as error:
            unknown = Unknown("advisories", UnknownReason.ADVISORIES_OUTDATED, str(error))
            outdated = (unknown,)

        return [
            self.matcher.match(server.name, Inventory(found.packages, found.unknowns + outdated))
            for server, found in zip(servers, inventories, strict=True)
        ]

    async def run_check(
        self, check: Check, server_name: str, *, scheduled: bool = False
    ) -> CheckResult:
        """Run one check. Raises ApprovalRequiredError before connecting if approval is missing."""
        server = self.servers.get(server_name)
        if check.author is Author.MODEL and not self.approvals.is_approved(server):
            raise ApprovalRequiredError(check, server.name)
        language = self.language
        async with self.open_session(server) as session:
            try:
                return await language.evaluate(check, self._target(server, session, scheduled))
            except UnknownError as error:
                return CheckResult(server.name, check.name, Status.UNKNOWN, unknown=error.unknown)

    async def _collect(self, server: Server, scheduled: bool) -> Inventory:
        packages: list[Package] = []
        unknowns: list[Unknown] = []
        async with self.open_session(server) as session:
            target = self._target(server, session, scheduled)
            try:
                system = await OperatingSystem.detect(session)
            except UnknownError as error:
                return Inventory(unknowns=(error.unknown,))
            try:
                distro_ecosystem(system)
            except UnknownError as error:
                unknowns.append(error.unknown)
            for collector in collectors_for(system):
                try:
                    found = await collector.collect(target, system)
                except UnknownError as error:
                    unknowns.append(error.unknown)
                else:
                    packages.extend(found.packages)
                    unknowns.extend(found.unknowns)
        return Inventory(tuple(packages), tuple(unknowns))

    def _target(self, server: Server, session: SshSession, scheduled: bool) -> Target:
        return Target(server, session, RootReader(session, self.grants, scheduled=scheduled))
