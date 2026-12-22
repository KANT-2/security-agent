from dataclasses import replace

from agent.advisories import AdvisoryStore
from agent.ecosystems import get_ecosystem
from agent.remediation.fix_list import format_fixes, package_fixes
from agent.remediation.impact import Impact
from agent.remediation.impact_analyzer import ImpactAnalyzer
from agent.remediation.impact_text import format_not_known
from agent.remediation.package_fix import PackageFix
from agent.remediation.remediation_error import RemediationError
from agent.remediation.runbook import Runbook
from agent.remediation.runbook_writer import RunbookWriter
from agent.results import Unknown
from agent.servers import ServerStore


class Remediation:
    """Looks up what fixing one vulnerability takes, for the command line and the agent (#62).

    It only reads: stored findings, snapshots and advisories. Servers are named by their
    registered names, and a name is checked with ServerStore.get (SEC-02). Nothing here runs a
    fix; the administrator does (AGT-02), or approves it command by command (REM-01).

    `runbooks` may simulate upgrades in containers, which takes minutes: only the command line
    asks for that. `stored_runbooks` reads kept simulations and starts none, for the agent: a
    conversation's model never starts a container on this host, nor blocks the web server
    while one runs (#137). Without it, `runbooks` serves both.
    """

    def __init__(
        self,
        servers: ServerStore,
        impacts: ImpactAnalyzer,
        runbooks: RunbookWriter,
        advisories: AdvisoryStore | None = None,
        stored_runbooks: RunbookWriter | None = None,
    ) -> None:
        self.servers = servers
        self.impacts = impacts
        self.runbooks = runbooks
        self.advisories = advisories
        self.stored_runbooks = stored_runbooks or runbooks

    def impact(self, advisory_id: str) -> Impact:
        """The impact of a vulnerability, by its CVE or the id of an OSV record of it.

        The servers that no finding names, but that were not judged or not in full, are told with
        it. Raises RemediationError when no registered server has it unresolved, naming them too:
        nothing found on a server that was never judged does not make it safe (CHK-04).
        """
        wanted = advisory_id.strip()
        not_settled = self.impacts.not_settled()
        for impact in self.impacts.analyze():
            if wanted == impact.advisory_id or wanted in impact.records:
                affected = {found.server for found in impact.servers}
                others = tuple(s for s in not_settled if s.subject not in affected)
                return replace(impact, not_known=others)
        if not_settled:
            raise RemediationError(
                f"No unresolved finding of {wanted} is kept, but some servers may have it."
                f" {format_not_known(not_settled)}"
            )
        raise RemediationError(f"No registered server has {wanted} unresolved")

    def of_server(self, server: str) -> tuple[list[Impact], Unknown | None]:
        """The unresolved vulnerabilities of one registered server, and why there may be others.

        The second is None only for a server that was judged in full: without it, an empty list
        does not mean that the server is clean (CHK-04).
        """
        name = self.servers.get(server).name
        unsettled = [s for s in self.impacts.not_settled() if s.subject == name]
        return self.impacts.analyze(name), unsettled[0] if unsettled else None

    def fixes_of(self, server: str, search: str = "") -> str:
        """What is left to fix on one registered server, by package, as text (REM-01)."""
        name = self.servers.get(server).name
        impacts, unsettled = self.of_server(name)
        return format_fixes(name, impacts, unsettled, search)

    def packages_of(self, server: str) -> tuple[list[PackageFix], Unknown | None]:
        """What is left to fix on one registered server, by package, and why there may be more
        (CHK-04)."""
        name = self.servers.get(server).name
        impacts, unsettled = self.of_server(name)
        return package_fixes(name, impacts), unsettled

    def runbooks_for(
        self, advisory_id: str, server: str | None = None, *, simulate: bool = True
    ) -> list[Runbook]:
        """The runbooks of a vulnerability: of one registered server, or of every one it affects.

        With simulate=False, no upgrade is simulated: only kept results are shown.
        Raises ServerError for a server that is not registered, and RemediationError when the
        vulnerability does not affect it.
        """
        name = self.servers.get(server).name if server is not None else None
        impact = self.impact(advisory_id)
        writer = self.runbooks if simulate else self.stored_runbooks
        if name is None:
            return writer.write(impact)
        return [self._runbook(writer, impact, name)]

    def fix(self, advisory_id: str, server: str) -> tuple[Impact, Runbook]:
        """A vulnerability's impact and its runbook on one registered server (#209).

        Nothing is simulated: only kept results are used. It raises what `runbooks_for` does.
        """
        name = self.servers.get(server).name
        impact = self.impact(advisory_id)
        return impact, self._runbook(self.stored_runbooks, impact, name)

    @staticmethod
    def _runbook(writer: RunbookWriter, impact: Impact, name: str) -> Runbook:
        unsettled = [server for server in impact.not_known if server.subject == name]
        if unsettled:
            raise RemediationError(
                f"No finding of {impact.advisory_id} is kept for {name}."
                f" {format_not_known(unsettled)}"
            )
        return writer.write_for(impact, name)

    def summary(self, runbook: Runbook) -> str:
        """The summary of the vulnerability from its OSV record, to explain a runbook with."""
        if self.advisories is None:
            return ""
        for step in runbook.steps:
            try:
                package = get_ecosystem(step.ecosystem).normalize(step.package)
            except ValueError:
                continue
            for advisory in self.advisories.find(step.ecosystem, package):
                if runbook.advisory_id in (advisory.id, *advisory.aliases) and advisory.summary:
                    return advisory.summary
        return ""
