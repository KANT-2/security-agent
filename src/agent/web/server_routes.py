from collections import Counter
from collections.abc import Sequence
from typing import Annotated

from fastapi import APIRouter, Depends
from pydantic import AwareDatetime
from starlette.concurrency import run_in_threadpool

from agent.access import (
    SUDO_FILE,
    ContainerLists,
    HostKey,
    RootDecision,
    RootRequest,
    SshdLogins,
    SshdSettings,
    render_sudo_rules,
)
from agent.application import Application
from agent.packages import library_names_request
from agent.probes import FactError, FactSpec
from agent.results import UnknownError, UnknownReason
from agent.scan import ServerHistory
from agent.servers import Server, ServerError
from agent.snapshots import Snapshot
from agent.users import User
from agent.web.collected_fact import CollectedFact
from agent.web.collected_view import CollectedView
from agent.web.connection_test import ConnectionTest
from agent.web.host_key_summary import HostKeySummary
from agent.web.page_access import PageAccess
from agent.web.root_choice import RootChoice
from agent.web.root_file import RootFile
from agent.web.root_grant_summary import RootGrantSummary
from agent.web.server_form import ServerForm
from agent.web.server_registration import ServerRegistration
from agent.web.server_scan_state import ServerScanState
from agent.web.server_scan_view import ServerScanView
from agent.web.server_summary import ServerSummary
from agent.web.stored_results import StoredResults
from agent.web.sudo_rules_text import SudoRulesText


def server_router(
    application: Application,
    access: PageAccess | None = None,
    scan_channels: Sequence[str] = (),
) -> APIRouter:
    """Registered servers: registering, testing, scanning and removing them (SRV-01, SRV-02,
    #209), and what they may read as root (SRV-05).

    These are the administrator's decisions, and no tool of the model reaches them: the app
    serves them to administrators only, and the history records which one made each (WEB-01). In
    development, the first administrator the page stands for. Registering is the one place an
    address is taken from the browser: everything else names a registered server (SEC-02).
    Without `access` the page is in development. `scan_channels` also tell what a scan started here
    newly found, as they do for the scheduled scan.
    """
    page = access or PageAccess(application, production=False)

    def actor(user: Annotated[User | None, Depends(page.admin)]) -> int | None:
        return user.id if user else None

    Actor = Annotated[int | None, Depends(actor)]
    router = APIRouter(prefix="/api/servers", tags=["servers"])

    def summary(server: Server) -> ServerSummary:
        return ServerSummary(
            name=server.name,
            user=server.user,
            address=server.address,
            port=server.port,
            authorized_key=application.keys.authorized_key(server.key_path),
            sshd_logins=application.grants.decision(SshdLogins.request(server.name)),
            sshd_settings=application.grants.decision(SshdSettings.request(server.name)),
            containers=application.grants.decision(ContainerLists.request(server.name)),
            libraries=application.grants.decision(library_names_request(server.name)),
        )

    @router.get("")
    def list_servers() -> list[ServerSummary]:
        return [summary(s) for s in application.servers.all()]

    @router.post("/host-key")
    async def read_host_key(form: ServerForm) -> HostKeySummary:
        """Step one of registering: the host key for the administrator to compare (SRV-02).

        Nothing is saved, no key is made and no login is tried.
        """
        form.check()
        host_key = await HostKey.fetch(form.address, form.port)
        return HostKeySummary(
            algorithm=host_key.algorithm,
            fingerprint=host_key.fingerprint,
            server_file=host_key.server_file,
        )

    @router.post("", status_code=201)
    async def register(registration: ServerRegistration, admin: Actor) -> ServerSummary:
        """Step two: save the server if it presents the host key the administrator compared.

        The host key is read from the server again rather than taken from the browser, so the key
        saved is the one the server presents and the administrator confirmed (SRV-02). Only then
        does the agent make the server's own login key (#115). The answer carries its public line
        for the administrator to authorize; the private key stays where the agent runs.
        """
        registration.check()
        host_key = await HostKey.fetch(registration.address, registration.port)
        if host_key.fingerprint != registration.fingerprint:
            raise ServerError(
                "The server now presents a host key other than the one you compared."
                " Read it again and compare before registering",
                code="host_key_changed",
            )
        server = await run_in_threadpool(
            application.register_with_new_key,
            registration.name,
            registration.address,
            registration.user,
            host_key.public_key,
            registration.port,
            actor=admin,
        )
        return summary(server)

    @router.post("/{name}/test")
    async def test_connection(name: str) -> ConnectionTest:
        """Log in to a registered server and read its system, as a scan would (SRV-01).

        A failure is an answer, not an error: it says why, as an unknown result does (CHK-04).
        """
        server = (await run_in_threadpool(application.servers.get, name)).name
        try:
            system = await application.test_connection(server)
        except UnknownError as error:
            unknown = error.unknown
            return ConnectionTest(
                server=server, connected=False, reason=unknown.reason, detail=unknown.detail
            )
        return ConnectionTest(
            server=server, connected=True, system=system.label, kernel=system.running_kernel
        )

    def scan_view(name: str) -> ServerScanView | None:
        server = application.servers.get(name).name
        scan = application.server_scans.latest(server)
        if scan is None:
            return None
        stage = None
        if scan.ended_at is None and application.server_scans.stage(scan.scan) is None:
            # It may have ended after its record was read: its end is recorded before its stage goes.
            scan = application.server_scans.latest(server) or scan
        files = []
        if scan.ended_at is None:
            stage = application.server_scans.stage(scan.scan)
            state = ServerScanState.LOST if stage is None else ServerScanState.RUNNING
        elif scan.failure:
            state = ServerScanState.FAILED
        else:
            state = ServerScanState.FINISHED
            files = application.scanner.root_requests(server)
        return ServerScanView(
            state=state,
            stage=stage,
            started_by=scan.started_by,
            started_at=scan.started_at,
            ended_at=scan.ended_at,
            verdict=scan.verdict or None,
            failure=scan.failure or None,
            report=application.server_scans.report(scan),
            root_files=[RootFile(fact=each.fact, path=each.path) for each in files],
        )

    @router.get("/{name}/scan")
    def read_scan(name: str) -> ServerScanView | None:
        """The latest scan an administrator started of a server, running or ended (#209)."""
        return scan_view(name)

    @router.post("/{name}/scan", status_code=202)
    async def start_scan(name: str, admin: Actor) -> ServerScanView | None:
        """Scan a server now, without a model. The answer comes while it runs (#209).

        It only reads the server, as every scan does (SEC-01).
        """
        await application.server_scans.start(name, scan_channels, actor=admin)
        return await run_in_threadpool(scan_view, name)

    @router.get("/{name}/results")
    def read_results(name: str) -> StoredResults:
        """What the last scans stored of a server, without connecting to it (#209)."""
        stored = application.reports.open_report(application.servers.get(name).name)
        if stored is None:
            return StoredResults()
        report, judged = stored
        return StoredResults(judged_at=judged, report=application.scanner.with_suppressed(report))

    @router.get("/{name}/collected")
    def read_collected(name: str) -> CollectedView:
        """What the last snapshot of a server holds, without connecting to it (CHK-06).

        Every accepted fact is told: its value, or why there is none (CHK-04).
        """
        snapshot = application.snapshots.latest(application.servers.get(name).name)
        if snapshot is None:
            return CollectedView()
        found = Counter(package.ecosystem for package in snapshot.inventory.packages)
        return CollectedView(
            collected_at=snapshot.collected_at,
            system=snapshot.system.label if snapshot.system else None,
            kernel=snapshot.system.running_kernel if snapshot.system else None,
            packages=dict(sorted(found.items())),
            facts=[_collected(spec, snapshot) for spec in application.facts.all()],
        )

    @router.get("/{name}/history")
    def read_history(name: str, before: AwareDatetime | None = None) -> ServerHistory:
        """The scans of a server and what each changed, newest first (#209).

        It goes back 12 months, a part at a time: `before` is what the last part gave.
        """
        return application.server_history.of(application.servers.get(name).name, before)

    @router.delete("/{name}", status_code=204)
    def unregister(name: str, admin: Actor) -> None:
        """Remove a server, its own activations (SRV-04) and the key the agent made for it."""
        application.unregister(name, actor=admin)

    @router.post("/{name}/root/{fact}")
    def decide_root(name: str, fact: str, choice: RootChoice, admin: Actor) -> RootGrantSummary:
        """Save the user's decision on reading the file of a fact as root (SRV-05).

        This is the user's decision, so resuming a conversation does not stand for it (SEC-06).
        Only a registered server and a fact of the catalog can be named, and the file is the one
        the catalog reads: the browser never names a path (SEC-02).
        """
        server = application.servers.get(name).name
        spec = application.facts.get(fact)
        if spec.probe != "file":
            raise FactError(f"{spec.name} is not read from a file")
        request = RootRequest(server, spec.name, spec.subject)
        application.grants.decide(request, choice.decision, actor=admin)
        return RootGrantSummary(
            server=server, fact=spec.name, path=spec.subject, decision=choice.decision
        )

    @router.get("/{name}/sudo-rules")
    def sudo_rules(name: str) -> SudoRulesText:
        """The sudo rules that let a server's scan account read as root, as `vuln-agent
        sudo-rules` prints them (SRV-05). Nothing is installed: the administrator reviews them
        and puts them on the server. They name every file of the catalog.
        """
        server = application.servers.get(name)
        rules = render_sudo_rules(server, catalog_files(application))
        return SudoRulesText(server=server.name, file=SUDO_FILE, rules=rules)

    @router.post("/{name}/sshd-logins")
    def decide_sshd_logins(name: str, choice: RootChoice, admin: Actor) -> RootGrantSummary:
        """Save whether scheduled scans may read sshd's authentication records (SRV-05, CHK-06).

        Only scheduled scans read them, to tell whether a snapshot can still be trusted, and they
        use only a permanent decision: so the choice is always or deny. Without one, the server
        is collected again at every scheduled scan.
        """
        if choice.decision == RootDecision.ONCE:
            raise ValueError(
                "Only scheduled scans read sshd's records, and they need always or deny"
            )
        request = SshdLogins.request(application.servers.get(name).name)
        application.grants.decide(request, choice.decision, actor=admin)
        return RootGrantSummary(
            server=request.server, fact=request.fact, path=request.path, decision=choice.decision
        )

    @router.post("/{name}/sshd-settings")
    def decide_sshd_settings(name: str, choice: RootChoice, admin: Actor) -> RootGrantSummary:
        """Save whether scans may read sshd's settings with sshd -T as root.

        One decision covers every sshd setting of the catalog (CHK-01, SRV-05). Every scan reads
        them, scheduled ones too, so the choice is always or deny, as for sshd's records.
        """
        if choice.decision == RootDecision.ONCE:
            raise ValueError("Every scan reads sshd's settings, so they need always or deny")
        request = SshdSettings.request(application.servers.get(name).name)
        application.grants.decide(request, choice.decision, actor=admin)
        return RootGrantSummary(
            server=request.server, fact=request.fact, path=request.path, decision=choice.decision
        )

    @router.post("/{name}/containers")
    def decide_containers(name: str, choice: RootChoice, admin: Actor) -> RootGrantSummary:
        """Save whether scans may read the package lists of running containers as root.

        One decision covers every container of the server and their names (CHK-07, SRV-05). Every
        scan reads them, scheduled ones too, so the choice is always or deny.
        """
        if choice.decision == RootDecision.ONCE:
            raise ValueError("Every scan reads the containers, so they need always or deny")
        request = ContainerLists.request(application.servers.get(name).name)
        application.grants.decide(request, choice.decision, actor=admin)
        return RootGrantSummary(
            server=request.server, fact=request.fact, path=request.path, decision=choice.decision
        )

    @router.post("/{name}/libraries")
    def decide_libraries(name: str, choice: RootChoice, admin: Actor) -> RootGrantSummary:
        """Save whether scans may look for library names as root where the scan account cannot.

        One decision covers every library search place of the server (SRV-05, VUL-03). Every scan
        searches them, scheduled ones too, so the choice is always or deny.
        """
        if choice.decision == RootDecision.ONCE:
            raise ValueError("Every scan searches for libraries, so they need always or deny")
        request = library_names_request(application.servers.get(name).name)
        application.grants.decide(request, choice.decision, actor=admin)
        return RootGrantSummary(
            server=request.server, fact=request.fact, path=request.path, decision=choice.decision
        )

    return router


def catalog_files(application: Application) -> list[str]:
    """The files of the fact catalog, whose attributes are read as root when need be (SRV-05)."""
    return [spec.subject for spec in application.facts.all() if spec.probe == "file"]


def _collected(spec: FactSpec, snapshot: Snapshot) -> CollectedFact:
    fact = CollectedFact(name=spec.name, about=spec.reason, root=spec.root, octal=spec.octal)
    if spec.name in snapshot.facts:
        return fact.model_copy(update={"value": snapshot.facts[spec.name]})
    unknown = snapshot.missing.get(spec.name)
    # An entry accepted after the snapshot was taken is in neither.
    return fact.model_copy(
        update={
            "missing": unknown.reason if unknown else UnknownReason.NOT_COLLECTED,
            "detail": unknown.detail if unknown else "",
        }
    )
