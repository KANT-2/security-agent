from fastapi import APIRouter

from agent.access import RootRequest
from agent.application import Application
from agent.probes import FactError
from agent.web.root_choice import RootChoice
from agent.web.root_grant_summary import RootGrantSummary
from agent.web.server_summary import ServerSummary


def server_router(application: Application) -> APIRouter:
    """Registered servers. Registering and removing stay on the command line (SRV-01)."""
    router = APIRouter(prefix="/api/servers", tags=["servers"])

    @router.get("")
    def list_servers() -> list[ServerSummary]:
        return [
            ServerSummary(name=s.name, user=s.user, address=s.address, port=s.port)
            for s in application.servers.all()
        ]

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
