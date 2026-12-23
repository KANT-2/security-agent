import asyncio
from collections.abc import Sequence
from datetime import date, timedelta
from pathlib import Path
from typing import Any

from langchain_core.tools import BaseTool
from langgraph.checkpoint.base import BaseCheckpointSaver

from agent.access import KeyFolder, OperatingSystem, RootGrantStore, SshSession, UnlockedKeys
from agent.advisories import (
    AdvisoryMatcher,
    AdvisoryStore,
    AdvisoryUpdater,
    KernelCveClient,
    KernelCveStore,
    KernelCveUpdater,
    KevClient,
    KevStore,
    NvdClient,
    NvdMatcher,
    NvdStore,
    NvdUpdater,
    OsvClient,
    VulnerabilityTexts,
)
from agent.assistant import (
    CLASSIFY_LOCK,
    TASK_TOOLS,
    WORK_ROLE,
    Assistant,
    CheckWriter,
    CheckWritingStore,
    ClassificationJob,
    ClassificationRound,
    ClassificationRun,
    ClassificationRunLog,
    ClassificationStore,
    ClassificationTimer,
    Classifier,
    ConversationRecorder,
    Conversations,
    ConversationStore,
    GuideBook,
    MainConversationDelivery,
    MainConversations,
    ModelCallLog,
    Redactor,
    ResultDeliveryStore,
    ResultSummarizer,
    RunbookExplainer,
    TaskAgent,
    TaskBudget,
    ToolCallLog,
    build_tools,
    command_tools,
    fix_list_tool,
    remediation_tools,
    writing_tools,
)
from agent.checks import (
    CheckLanguage,
    CheckStore,
    CheckTrial,
    InterpretedLanguage,
    Interpreter,
)
from agent.notify import NotificationLog
from agent.probes import FactCatalog
from agent.remediation import (
    NOT_IN_CONVERSATION,
    ImpactAnalyzer,
    NoUpgradeTester,
    Remediation,
    Runbook,
    RunbookWriter,
    TerminalLog,
    UpgradeAnalyzer,
    UpgradeTestStore,
    WorkCommandStore,
    WorkRunner,
    WorkTerminals,
    each_place,
    upgrade_tester,
)
from agent.scan import (
    AdvisoryEventStore,
    Evaluator,
    ExposureReader,
    OverviewStore,
    ReportStore,
    Scanner,
    ScanRunLog,
    ScanTimer,
    ScheduledScan,
    ServerHistoryStore,
    ServerLookLog,
    ServerScanLog,
    ServerScans,
    SuppressionStore,
)
from agent.servers import (
    Server,
    ServerError,
    ServerStore,
    WorkAccount,
    WorkAccountStore,
    check_key_file,
)
from agent.settings import (
    check_limit,
    classify_limit,
    classify_tokens,
    summary_tokens,
    task_model,
    task_timeout,
    upgrade_test_runtime,
)
from agent.snapshots import Collector, SnapshotStore
from agent.storage import Database
from agent.users import (
    Authenticator,
    BrowserStore,
    CredentialStore,
    LoginAttemptLog,
    PasswordHasher,
    PreferenceStore,
    SecretBox,
    SessionStore,
    UserStatus,
    UserStore,
)


class Application:
    """Creates the parts and connects them.

    What moved to Postgres is in `database` (#38); the rest is still below `data`.
    """

    def __init__(
        self, data: Path, database: Database, language: CheckLanguage | None = None
    ) -> None:
        self.database = database
        self.users = UserStore(database)
        # A password and an authenticator app, both required (WEB-01). The key that seals the
        # apps' secrets stays in the data directory, apart from the database.
        self.sessions = SessionStore(database)
        self.credentials = CredentialStore(database)
        self.authenticator = Authenticator(
            self.users,
            self.credentials,
            self.sessions,
            LoginAttemptLog(database),
            BrowserStore(database),
            SecretBox(data / "otp.key"),
            PasswordHasher(),
        )
        self.preferences = PreferenceStore(database)
        self.servers = ServerStore(database)
        self.keys = KeyFolder(data / "keys")
        self.grants = RootGrantStore(database)
        self.facts = FactCatalog(database)
        self.checks = CheckStore(database)
        self.snapshots = SnapshotStore(database)
        self.suppressions = SuppressionStore(database)
        # The guides to using this product, deployed with the code (#113).
        self.guides = GuideBook.load()
        redactor = Redactor(self.servers)
        # What users said and what the agent did, kept for the screen and audits (#69).
        self.conversation_records = ConversationStore(database, redactor)
        self.records = ConversationRecorder(
            self.conversation_records, ToolCallLog(database, redactor), ModelCallLog(database)
        )
        self.advisories = advisories = AdvisoryStore(data / "advisories.db")
        # NVD's records, for software OSV does not cover (#108), in a file of their own: writing
        # them takes minutes, and scans write the OSV data meanwhile. A scan downloads them only
        # when a server has a package the reviewed table maps.
        self.nvd = NvdStore(data / "nvd.db")
        # Why each is vulnerable, in the data's words (AGT-02).
        self.vulnerability_texts = VulnerabilityTexts(advisories, self.nvd)
        self.nvd_updater = NvdUpdater(NvdClient(), self.nvd)
        # Which source files the kernel's CVEs are in, to tell whether their module runs (#99).
        kernel = KernelCveStore(data / "kernel-cves.json")
        # What scheduled scans did with each server, for its history (#209).
        looks = ServerLookLog(database)
        self.server_history = ServerHistoryStore(database)
        self.scanner = Scanner(
            self.servers,
            Collector(self.facts, self.grants),
            self.snapshots,
            AdvisoryUpdater(
                OsvClient(),
                advisories,
                self.nvd_updater,
                KernelCveUpdater(KernelCveClient(), kernel),
            ),
            Evaluator(
                matcher := AdvisoryMatcher(advisories, NvdMatcher(self.nvd)),
                self.checks,
                language or InterpretedLanguage(Interpreter(), self.facts),
                ExposureReader(matcher, kernel),
            ),
            self.suppressions,
            looks,
        )
        # New vulnerabilities and their classification (AGT-05): CISA's KEV list beside the
        # vulnerability data, the events (#63), and the history with administrators' answers.
        self.kev = KevStore(data / "kev.json")
        self.advisory_events = AdvisoryEventStore(database)
        self.classifications = ClassificationStore(database)
        self.check_writings = CheckWritingStore(database)
        self.classification_runs = ClassificationRunLog(database)
        self.reports = ReportStore(database)
        # Where all servers stand and what to fix first, for the first page (WEB-01).
        overview = OverviewStore(database, self.reports, self.suppressions)
        self.overview = overview.by_cve(advisories.cves)
        # Every user's conversation with the agent, where scheduled scans post results (WEB-02).
        self.main_conversations = MainConversations(self.conversation_records)
        self.result_deliveries = ResultDeliveryStore(database)
        self.notifications = NotificationLog(database)
        self.scheduled_scan = ScheduledScan(
            self.servers,
            self.scanner,
            self.reports,
            self.notifications,
            self.suppressions,
            MainConversationDelivery(
                self.main_conversations,
                self.result_recipients,
                ResultSummarizer(self.task_agent, summary_tokens),
            ),
            looks,
        )
        self.scan_runs = ScanRunLog(database)
        # The scans of one server that administrators start from the page (#209).
        self.server_scans = ServerScans(database, self.scheduled_scan, ServerScanLog(database))
        # What fixing a vulnerability takes, read from stored findings (#34). A runtime setting
        # that cannot be used leaves simulations unknown with its reason, and stops nothing else.
        try:
            tester = upgrade_tester(upgrade_test_runtime())
        except ValueError as error:
            tester = NoUpgradeTester(str(error))
        tests = UpgradeTestStore(database)
        self.remediation = Remediation(
            self.servers,
            ImpactAnalyzer(self.reports, self.snapshots, self.facts, self.suppressions, advisories),
            RunbookWriter(UpgradeAnalyzer(tester, tests)),
            # The agent reads kept simulations only, and starts no container (#137).
            stored_runbooks=RunbookWriter(
                UpgradeAnalyzer(NoUpgradeTester(NOT_IN_CONVERSATION), tests)
            ),
            texts=self.vulnerability_texts,
        )
        # Commands administrators approve, run with a work account of their own (REM-01). Only the
        # administrators' API uses these: they are given to no tool, scan or automatic job.
        self.work_accounts = WorkAccountStore(database)
        self.work_keys = UnlockedKeys()
        self.work_commands = WorkCommandStore(database)
        self.work = WorkRunner(self.work_commands, self.servers, self.work_accounts, self.work_keys)
        # The shells administrators type in themselves (REM-02), for the same API alone.
        self.terminals = WorkTerminals(
            TerminalLog(database), self.servers, self.work_accounts, self.work_keys
        )

    def classification_job(self, max_asked: int | None = None) -> ClassificationJob:
        """The job that classifies new vulnerabilities and has checks written (AGT-05), asking
        about at most `max_asked` at a time. Make one for each run: its calls of the model share
        one token budget (2026-12-21).

        It uses the model for automatic tasks (VULN_AGENT_TASK_MODEL) through the task agent,
        never another one (MDL-04). Without it nothing is asked, and the result says so. Its
        result goes where the scheduled scan's does: to every user who receives results, and to
        the channels the administrator names (WEB-02).
        """
        budget = TaskBudget(classify_tokens())
        asking = ClassificationRound(
            self.task_agent(budget), self.classifications, max_asked=max_asked
        )
        writer = CheckWriter(
            self._task_agent(writing_tools(self.facts, self.checks, self.scanner), budget),
            self.facts,
            self.checks,
            self.check_writings,
            self.scanner,
            max_asked=check_limit(),
        )
        return ClassificationJob(
            self.servers,
            self.scanner,
            self.advisories,
            KevClient(),
            self.kev,
            self.advisory_events,
            Classifier(asking),
            self.main_conversations,
            self.result_recipients,
            self.notifications,
            writer,
            self.nvd,
        )

    async def classify(
        self, since: date, channels: Sequence[str] = (), max_asked: int | None = None
    ) -> ClassificationRun:
        """Run that job once now, for `vuln-agent classify`. The timer then waits its interval.

        Raises ValueError while another process runs it: both would ask about the same.
        """
        job = self.classification_job(max_asked)
        with self.database.try_lock(CLASSIFY_LOCK) as taken:
            if not taken:
                raise ValueError("New vulnerabilities are being classified right now: try later")
            self.database.ensure_partitions()
            self.classification_runs.started()
            try:
                run = await job.run(since, channels)
            except Exception as error:
                self.classification_runs.failed(type(error).__name__)
                raise
            self.classification_runs.finished()
        return run

    def classification_timer(
        self, since: date, channels: Sequence[str], hours: float
    ) -> ClassificationTimer:
        """The timer that runs that job every `hours` in the web process (AGT-05)."""
        return ClassificationTimer(
            self.database,
            lambda: self.classification_job(classify_limit()),
            self.classification_runs,
            since,
            channels,
            timedelta(hours=hours),
        )

    def scan_timer(self, channels: Sequence[str], hours: float) -> ScanTimer:
        """The timer that runs the scheduled scan every `hours` in the web process (OPS-01)."""
        return ScanTimer(
            self.database,
            self.scheduled_scan,
            self.scan_runs,
            channels,
            timedelta(hours=hours),
        )

    def register(self, server: Server, *, actor: int | None = None) -> None:
        """Register a server whose host key the administrator has confirmed (SRV-02).

        `actor` is the administrator on the web page, or None from the command line.
        """
        check_key_file(server.key_path)
        self.servers.add(server, actor=actor)

    def register_with_new_key(
        self,
        name: str,
        address: str,
        user: str,
        host_key: str,
        port: int = 22,
        *,
        actor: int | None = None,
    ) -> Server:
        """Register a server with a key the agent makes for it, as the web page does (#115).

        The key is made only now, once the host key is confirmed, and deleted again if the server
        cannot be saved, so a refused registration leaves no key behind.
        """
        try:
            key_path = self.keys.create(name)
        except OSError as error:
            reason = error.strerror or type(error).__name__
            raise ServerError(
                f"Could not make a key for {name}: {reason}", code="key_not_made"
            ) from None
        server = Server(name, address, user, key_path, host_key, port)
        try:
            self.register(server, actor=actor)
        except BaseException:
            self.keys.remove(key_path)
            raise
        return server

    def unregister(self, name: str, *, actor: int | None = None) -> None:
        """Unregister a server, and drop the activations that applied only to it (SEC-02, SRV-04).

        Activations go first: if removing the server then fails, it has only lost activations, and
        a server registered later under the same name never inherits them. A key the agent made
        for the server goes last; a key given by path stays. Its work account goes with it.
        """
        key_path = self.servers.get(name).key_path
        if self.work_accounts.find(name) is not None:
            self.remove_work_account(name, actor=actor)
        self.checks.forget_server(name, actor=actor)
        self.servers.remove(name, actor=actor)
        try:
            self.keys.remove(key_path)
        except OSError as error:
            reason = error.strerror or type(error).__name__
            raise ServerError(
                f"Removed {name}, but could not delete the key made for it: {reason}",
                code="key_left",
            ) from None

    def add_work_account(self, server: str, user: str, passphrase: str, *, actor: int) -> None:
        """Register the account that runs approved commands on a server, with a new key (REM-01).

        The key's file is locked with the passphrase, which is kept nowhere. A refused
        registration leaves no key behind.
        """
        name = self.servers.get(server).name
        try:
            key_path = self.keys.create_locked(name, passphrase)
        except OSError as error:
            reason = error.strerror or type(error).__name__
            raise ServerError(
                f"Could not make a key for {name}: {reason}", code="key_not_made"
            ) from None
        try:
            self.work_accounts.add(WorkAccount(name, user, key_path), actor=actor)
        except BaseException:
            self.keys.remove(key_path)
            raise

    def remove_work_account(self, server: str, *, actor: int | None) -> None:
        """Forget a server's work account, lock its key for everyone and delete the key."""
        account = self.work_accounts.remove(server, actor=actor)
        self.work_keys.forget(server)
        try:
            self.keys.remove(account.key_path)
        except OSError as error:
            reason = error.strerror or type(error).__name__
            raise ServerError(
                f"Removed the work account, but could not delete its key: {reason}",
                code="key_left",
            ) from None

    def try_check(
        self, name: str, version: int, server: str, *, actor: int | None = None
    ) -> CheckTrial:
        """Run a version on the latest snapshot of a server for an administrator (SRV-04).

        It is kept as seen if the check ran, which activating a draft needs. The model has no way
        here, and is never told the verdict (AGT-04).
        """
        trial = self.scanner.try_check(self.checks.get(name, version), server)
        return self.checks.save_trial(trial, actor=actor) if trial.ran else trial

    async def test_connection(self, name: str) -> OperatingSystem:
        """Raises UnknownError if the server cannot be reached."""
        async with SshSession(self.servers.get(name)) as session:
            return await OperatingSystem.detect(session)

    def assistant(
        self, model: str, checkpointer: BaseCheckpointSaver[Any], effort: str | None = None
    ) -> Assistant:
        """effort is the reasoning effort the user picked; None keeps the model's default."""
        tools = [
            *build_tools(self.servers, self.facts, self.checks, self.scanner),
            *remediation_tools(self.remediation),
        ]
        return Assistant(
            model,
            tools,
            Redactor(self.servers),
            checkpointer,
            effort,
            preferences=self.preferences,
            records=self.records,
            guides=self.guides,
        )

    def work_assistant(
        self,
        model: str,
        checkpointer: BaseCheckpointSaver[Any],
        effort: str | None,
        server: str,
    ) -> Assistant:
        """The assistant of a remediation conversation for one server (REM-01).

        It can propose commands for that server, and is given only what keeps a command, reads its
        state and reads what an administrator sent of its output: approving, running and sending
        stay with the administrators' API. Of the usual
        tools it has a scan, to see whether a fix worked, and those that explain fixes.
        """
        name = self.servers.get(server).name
        reading = build_tools(self.servers, self.facts, self.checks, self.scanner)
        tools = [
            *[tool for tool in reading if tool.name == "scan_server"],
            *remediation_tools(self.remediation),
            fix_list_tool(self.remediation, name),
            *command_tools(name, self.work_commands.propose, self.work.get, self.work.sent),
        ]
        return Assistant(
            model,
            tools,
            Redactor(self.servers),
            checkpointer,
            effort,
            preferences=self.preferences,
            records=self.records,
            role=WORK_ROLE.format(server=name),
        )

    async def explain_runbook(self, advisory_id: str, server: str) -> Runbook:
        """A runbook with what the model for automatic tasks wrote about it, or a note on why
        there is nothing (#209, MDL-04). An administrator asks for it on the page.

        The model gets no name, address or service of the server, only how much is touched
        (SEC-04).
        """
        impact, runbook = await asyncio.to_thread(self.remediation.fix, advisory_id, server)
        summary = await asyncio.to_thread(self.remediation.summary, runbook)
        found = each_place(each for each in impact.servers if each.server == runbook.server)
        explainer = RunbookExplainer(task_model(), ModelCallLog(self.database))
        return await explainer.explain(runbook, summary, found, korean=True)

    def start_work_conversation(self, server: str, *, actor: int) -> str:
        """Make an administrator's remediation conversation for a server, and return its thread.

        Raises ServerError if the server is not registered or has no work account.
        """
        name = self.work_accounts.get(self.servers.get(server).name).server
        thread_id = Conversations.new_thread()
        self.conversation_records.start(actor, thread_id, "", work_server=name)
        return thread_id

    def page_user(self) -> int | None:
        """Who the web page stands for in development, where nobody signs in (WEB-01).

        With VULN_AGENT_PRODUCTION=false the page opens without signing in, on this computer
        only, and whoever opens it makes the administrator's decisions. So their turns are
        recorded and their answer settings kept as the first administrator's (#69, #47). None
        until one is made with `vuln-agent user create-admin`: turns are then neither recorded nor
        remembered. In production the signed-in user is the page's user instead.
        """
        admin = self.users.first_admin()
        return admin.id if admin else None

    def result_recipients(self) -> list[int]:
        """Who receives scheduled scan results in their main conversation (WEB-02).

        Every approved user, but those who turned it off on the settings page. None means the
        chat tells nobody: without a channel, the scheduled scan then does not run (OPS-01).
        """
        return [
            user.id
            for user in self.users.all()
            if user.status is UserStatus.APPROVED and self.result_deliveries.receives(user.id)
        ]

    def archive_conversation(self, thread_id: str) -> None:
        """Hide a deleted conversation's record from its user. Its messages are kept (#69)."""
        record = self.conversation_records.get(thread_id)
        if record is not None:
            self.conversation_records.archive(record.id)

    def conversations(self, checkpointer: BaseCheckpointSaver[Any]) -> Conversations:
        """The conversations of the web server process, kept in one checkpointer (#48)."""
        return Conversations(
            lambda model, effort: self.assistant(model, checkpointer, effort),
            lambda model, effort, server: self.work_assistant(model, checkpointer, effort, server),
        )

    def task_agent(self, budget: TaskBudget | None = None) -> TaskAgent:
        """The agent for simple automatic tasks (#78), with the model the administrator set.

        Give a budget made for the job to stop its runs once the tokens are used (AGT-05). A
        setting that cannot be used is told by each run, not raised, so the job goes on. Each
        model call is kept in model_calls (#124 (c)).
        """
        tools = build_tools(self.servers, self.facts, self.checks, self.scanner)
        return self._task_agent([tool for tool in tools if tool.name in TASK_TOOLS], budget)

    def _task_agent(self, tools: list[BaseTool], budget: TaskBudget | None) -> TaskAgent:
        try:
            timeout, setup_error = task_timeout(), None
        except ValueError as error:
            timeout, setup_error = None, str(error)
        return TaskAgent(
            task_model(),
            tools,
            Redactor(self.servers),
            timeout=timeout,
            budget=budget,
            setup_error=setup_error,
            calls=ModelCallLog(self.database),
        )
