from pathlib import Path
from typing import Any

from langgraph.checkpoint.base import BaseCheckpointSaver

from agent.access import OperatingSystem, RootGrantStore, SshSession
from agent.advisories import AdvisoryMatcher, AdvisoryStore, AdvisoryUpdater, OsvClient
from agent.assistant import Assistant, Redactor, build_tools
from agent.checks import CheckLanguage, CheckStore
from agent.scan import ReportStore, Scanner, ScheduledScan
from agent.servers import ApprovalStore, Server, ServerStore, check_key_file


class Application:
    """Creates the parts and connects them. Everything the agent stores is below `data`."""

    def __init__(self, data: Path, language: CheckLanguage | None = None) -> None:
        database = data / "agent.db"
        self.servers = ServerStore(database)
        self.approvals = ApprovalStore(database)
        self.grants = RootGrantStore(database)
        self.checks = CheckStore(database)
        advisories = AdvisoryStore(data / "advisories.db")
        self.scanner = Scanner(
            self.servers,
            self.approvals,
            self.grants,
            AdvisoryUpdater(OsvClient(), advisories),
            AdvisoryMatcher(advisories),
            language,
        )
        self.scheduled_scan = ScheduledScan(
            self.servers, self.checks, self.scanner, ReportStore(database)
        )

    def register(self, server: Server) -> None:
        """Register a server whose host key the administrator has confirmed (SRV-02)."""
        check_key_file(server.key_path)
        self.servers.add(server)

    async def test_connection(self, name: str) -> OperatingSystem:
        """Raises UnknownError if the server cannot be reached."""
        async with SshSession(self.servers.get(name)) as session:
            return await OperatingSystem.detect(session)

    def assistant(self, model: str, checkpointer: BaseCheckpointSaver[Any]) -> Assistant:
        tools = build_tools(self.servers, self.checks, self.scanner)
        return Assistant(model, tools, Redactor(self.servers), checkpointer)
