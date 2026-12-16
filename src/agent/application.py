from pathlib import Path
from typing import Any

from langgraph.checkpoint.base import BaseCheckpointSaver

from agent.access import OperatingSystem, RootGrantStore, SshSession
from agent.advisories import AdvisoryMatcher, AdvisoryStore, AdvisoryUpdater, OsvClient
from agent.assistant import Assistant, Conversations, Redactor, build_tools
from agent.checks import CheckLanguage, CheckStore
from agent.notify import NotificationLog
from agent.probes import FactCatalog
from agent.scan import Evaluator, ReportStore, Scanner, ScheduledScan, SuppressionStore
from agent.servers import Server, ServerStore, check_key_file
from agent.snapshots import Collector, SnapshotStore
from agent.storage import Database
from agent.users import PreferenceStore, UserStore


class Application:
    """Creates the parts and connects them.

    What moved to Postgres is in `database` (#38); the rest is still below `data`.
    """

    def __init__(
        self, data: Path, database: Database, language: CheckLanguage | None = None
    ) -> None:
        self.database = database
        self.users = UserStore(database)
        self.preferences = PreferenceStore(database)
        self.servers = ServerStore(database)
        self.grants = RootGrantStore(database)
        files = data / "agent.db"
        self.facts = FactCatalog(database)
        self.checks = CheckStore(files)
        self.snapshots = SnapshotStore(database)
        self.suppressions = SuppressionStore(database)
        advisories = AdvisoryStore(data / "advisories.db")
        self.scanner = Scanner(
            self.servers,
            Collector(self.facts, self.grants),
            self.snapshots,
            AdvisoryUpdater(OsvClient(), advisories),
            Evaluator(AdvisoryMatcher(advisories), self.checks, language),
        )
        self.scheduled_scan = ScheduledScan(
            self.servers,
            self.scanner,
            ReportStore(database),
            NotificationLog(database),
            self.suppressions,
        )

    def register(self, server: Server, *, actor: int | None = None) -> None:
        """Register a server whose host key the administrator has confirmed (SRV-02).

        `actor` is the administrator on the web page, or None from the command line.
        """
        check_key_file(server.key_path)
        self.servers.add(server, actor=actor)

    def unregister(self, name: str, *, actor: int | None = None) -> None:
        """Unregister a server, and drop the activations that applied only to it (SEC-02, SRV-04).

        Activations go first: if removing the server then fails, it has only lost activations, and
        a server registered later under the same name never inherits them.
        """
        self.checks.forget_server(name)
        self.servers.remove(name, actor=actor)

    async def test_connection(self, name: str) -> OperatingSystem:
        """Raises UnknownError if the server cannot be reached."""
        async with SshSession(self.servers.get(name)) as session:
            return await OperatingSystem.detect(session)

    def assistant(
        self, model: str, checkpointer: BaseCheckpointSaver[Any], effort: str | None = None
    ) -> Assistant:
        """effort is the reasoning effort the user picked; None keeps the model's default."""
        tools = build_tools(self.servers, self.facts, self.checks, self.scanner)
        return Assistant(
            model, tools, Redactor(self.servers), checkpointer, effort, preferences=self.preferences
        )

    def conversations(self, checkpointer: BaseCheckpointSaver[Any]) -> Conversations:
        """The conversations of the web server process, kept in one checkpointer (#48)."""
        return Conversations(lambda model, effort: self.assistant(model, checkpointer, effort))
