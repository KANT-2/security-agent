from fastapi import APIRouter

from agent.application import Application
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

    return router
