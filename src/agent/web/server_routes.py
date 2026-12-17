from fastapi import APIRouter
from starlette.concurrency import run_in_threadpool

from agent.access import HostKey, RootRequest
from agent.application import Application
from agent.probes import FactError
from agent.results import UnknownError
from agent.servers import Server, ServerError, check_key_file
from agent.web.connection_test import ConnectionTest
from agent.web.host_key_summary import HostKeySummary
from agent.web.root_choice import RootChoice
from agent.web.root_grant_summary import RootGrantSummary
from agent.web.server_form import ServerForm
from agent.web.server_registration import ServerRegistration
from agent.web.server_summary import ServerSummary


def server_router(application: Application) -> APIRouter:
    """Registered servers: registering, testing and removing them (SRV-01, SRV-02).

    These are the administrator's decisions, and no tool of the model reaches them. Until sign-in
    is decided (WEB-01), whoever opens the page on this computer makes them, as with check
    activation, and the history records no actor. Registering is the one place an address is
    taken from the browser: everything else names a registered server (SEC-02).
    """
    router = APIRouter(prefix="/api/servers", tags=["servers"])

    @router.get("")
    def list_servers() -> list[ServerSummary]:
        return [_summary(s) for s in application.servers.all()]

    @router.post("/host-key")
    async def read_host_key(form: ServerForm) -> HostKeySummary:
        """Step one of registering: the host key for the administrator to compare (SRV-02).

        Nothing is saved, and no login is tried. The key file is checked first, so a key that
        would be refused is known before the comparison (SRV-01).
        """
        await run_in_threadpool(check_key_file, form.checked_key_path())
        host_key = await HostKey.fetch(form.address, form.port)
        return HostKeySummary(
            algorithm=host_key.algorithm,
            fingerprint=host_key.fingerprint,
            server_file=host_key.server_file,
        )

    @router.post("", status_code=201)
    async def register(registration: ServerRegistration) -> ServerSummary:
        """Step two: save the server if it presents the host key the administrator compared.

        The key is read from the server again rather than taken from the browser, so the key
        saved is the one the server presents and the administrator confirmed (SRV-02).
        """
        key_path = registration.checked_key_path()
        host_key = await HostKey.fetch(registration.address, registration.port)
        if host_key.fingerprint != registration.fingerprint:
            raise ServerError(
                "The server now presents a host key other than the one you compared."
                " Read it again and compare before registering"
            )
        server = Server(
            registration.name,
            registration.address,
            registration.user,
            key_path,
            host_key.public_key,
            registration.port,
        )
        await run_in_threadpool(application.register, server)
        return _summary(server)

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
        """Remove a server, and the activations that applied only to it (SEC-02, SRV-04)."""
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

    return router


def _summary(server: Server) -> ServerSummary:
    return ServerSummary(
        name=server.name, user=server.user, address=server.address, port=server.port
    )
