from agent.advisories import AdvisoryStore
from agent.ecosystems import get_ecosystem
from agent.remediation.impact import Impact
from agent.remediation.impact_analyzer import ImpactAnalyzer
from agent.remediation.runbook import Runbook
from agent.remediation.runbook_writer import RunbookWriter
from agent.servers import ServerStore


class Remediation:
    """Looks up what fixing one vulnerability takes, for the command line and the agent (#62).

    It only reads: stored findings, snapshots and advisories. Servers are named by their
    registered names, and a name is checked with ServerStore.get (SEC-02). Nothing here runs a
    fix; the administrator does (AGT-02).
    """

    def __init__(
        self,
        servers: ServerStore,
        impacts: ImpactAnalyzer,
        runbooks: RunbookWriter,
        advisories: AdvisoryStore | None = None,
    ) -> None:
        self.servers = servers
        self.impacts = impacts
        self.runbooks = runbooks
        self.advisories = advisories

    def impact(self, advisory_id: str) -> Impact:
        """The impact of a vulnerability, by its CVE or the id of an OSV record of it.

        Raises LookupError when no registered server has it unresolved.
        """
        wanted = advisory_id.strip()
        for impact in self.impacts.analyze():
            if wanted == impact.advisory_id or wanted in impact.records:
                return impact
        raise LookupError(f"No registered server has {wanted} unresolved")

    def runbooks_for(self, advisory_id: str, server: str | None = None) -> list[Runbook]:
        """The runbooks of a vulnerability: of one registered server, or of every one it affects.

        Raises ServerError for a server that is not registered, and LookupError when the
        vulnerability does not affect it.
        """
        name = self.servers.get(server).name if server is not None else None
        impact = self.impact(advisory_id)
        if name is None:
            return self.runbooks.write(impact)
        return [self.runbooks.write_for(impact, name)]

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
