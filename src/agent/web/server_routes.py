from fastapi import APIRouter
from starlette.concurrency import run_in_threadpool

from agent.access import HostKey, RootDecision, RootRequest, SshdLogins, render_root_helper
from agent.application import Application
from agent.probes import FactError
from agent.results import UnknownError
from agent.servers import Server, ServerError
from agent.web.connection_test import ConnectionTest
from agent.web.host_key_summary import HostKeySummary
from agent.web.root_choice import RootChoice
from agent.web.root_grant_summary import RootGrantSummary
from agent.web.root_helper_script import RootHelperScript
from agent.web.server_form import ServerForm
from agent.web.server_registration import ServerRegistration
from agent.web.server_summary import ServerSummary


def server_router(application: Application) -> APIRouter:
    """Registered servers: registering, testing and removing them (SRV-01, SRV-02), and what
    the read helper may read on them (SRV-05).

    These are the administrator's decisions, and no tool of the model reaches them. Until sign-in
    is decided (WEB-01), whoever opens the page on this computer makes them, as with check
    activation, and the history records no actor. Registering is the one place an address is
    taken from the browser: everything else names a registered server (SEC-02).
    """
    router = APIRouter(prefix="/api/servers", tags=["servers"])

    def summary(server: Server) -> ServerSummary:
        return ServerSummary(
            name=server.name,
            user=server.user,
            address=server.address,
            port=server.port,
            authorized_key=application.keys.authorized_key(server.key_path),
            sshd_logins=application.grants.decision(SshdLogins.request(server.name)),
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
    async def register(registration: ServerRegistration) -> ServerSummary:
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
                " Read it again and compare before registering"
            )
        server = await run_in_threadpool(
            application.register_with_new_key,
            registration.name,
            registration.address,
            registration.user,
            host_key.public_key,
            registration.port,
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

    @router.delete("/{name}", status_code=204)
    def unregister(name: str) -> None:
        """Remove a server, its own activations (SRV-04) and the key the agent made for it."""
        application.unregister(name)

    @router.post("/{name}/root/{fact}")
    def decide_root(name: str, fact: str, choice: RootChoice) -> RootGrantSummary:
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
        application.grants.decide(request, choice.decision)
        return RootGrantSummary(
            server=server, fact=spec.name, path=spec.subject, decision=choice.decision
        )

    @router.get("/{name}/root-helper")
    def root_helper(name: str) -> RootHelperScript:
        """The script that installs the read helper on a server, as `vuln-agent root-helper`
        prints it (SRV-05). Nothing is installed: the administrator reviews and runs it.
        """
        server = application.servers.get(name)
        return RootHelperScript(server=server.name, script=render_root_helper(server))

    @router.post("/{name}/sshd-logins")
    def decide_sshd_logins(name: str, choice: RootChoice) -> RootGrantSummary:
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
        application.grants.decide(request, choice.decision)
        return RootGrantSummary(
            server=request.server, fact=request.fact, path=request.path, decision=choice.decision
        )

    return router
