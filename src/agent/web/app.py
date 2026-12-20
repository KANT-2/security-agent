import logging
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.memory import InMemorySaver

from agent.application import Application
from agent.checks import CheckError
from agent.models import ModelAvailability
from agent.probes import FactError
from agent.results import UnknownError
from agent.servers import ServerError
from agent.storage import DatabaseError
from agent.web.chat_routes import DATABASE_UNAVAILABLE, chat_router
from agent.web.check_routes import check_router
from agent.web.content_security_policy import ContentSecurityPolicy
from agent.web.go_address_filter import GO, GoAddressFilter
from agent.web.model_routes import model_router
from agent.web.request_guard import RequestGuard
from agent.web.server_routes import server_router
from agent.web.settings_routes import settings_router

LOCAL_HOSTS = ("127.0.0.1", "localhost")

logger = logging.getLogger(__name__)


def create_app(
    application: Application,
    *,
    frontend: Path | None = None,
    hosts: Sequence[str] = LOCAL_HOSTS,
    checkpointer: BaseCheckpointSaver[Any] | None = None,
    scan_hours: float | None = None,
    scan_channels: Sequence[str] = (),
) -> FastAPI:
    """Build the web app for one computer: users and login are not decided yet (WEB-01).

    `frontend` is the built React app. It is served from the same address, so no cross-origin
    access is ever allowed. Only `hosts` may be named in requests: add a name only for a proxy you
    trust, such as VS Code port forwarding. Conversations are kept in `checkpointer`: the web
    command gives the database's (#46). Without one they are kept in memory and end when the app
    stops. `scan_hours` is how often this server runs scheduled scans, None when it runs none, and
    `scan_channels` the channels that tell their results: the main conversation and the settings
    page show them (WEB-02).
    """
    # The interactive API pages load scripts from the internet, so they are left out.
    availability = ModelAvailability()
    app = FastAPI(title="vuln-agent", docs_url=None, redoc_url=None, lifespan=availability.lifespan)
    app.add_middleware(RequestGuard, hosts=hosts)
    app.add_middleware(ContentSecurityPolicy)
    for error in (ServerError, CheckError, FactError, ValueError):
        app.add_exception_handler(error, _rejected)
    app.add_exception_handler(NotImplementedError, _not_implemented)
    app.add_exception_handler(DatabaseError, _unavailable)
    app.add_exception_handler(UnknownError, _unreachable)
    if checkpointer is None:
        checkpointer = InMemorySaver()
    app.include_router(
        chat_router(
            application, checkpointer, availability, scan_hours, scan_channels=scan_channels
        )
    )
    app.include_router(settings_router(application, scan_hours, scan_channels))
    app.include_router(check_router(application))
    app.include_router(server_router(application))
    app.include_router(model_router(availability))
    if frontend is not None and frontend.is_dir():
        page = frontend / "index.html"

        # /go/<address> is the page that warns before leaving for an address a model wrote. The
        # page reads the address from its own location: nothing here repeats it (#133).
        @app.get(GO + "{address:path}", include_in_schema=False)
        async def go(address: str) -> FileResponse:
            return FileResponse(page)

        app.mount("/", StaticFiles(directory=frontend, html=True), name="frontend")
    _hide_go_addresses()
    return app


def _hide_go_addresses() -> None:
    access = logging.getLogger("uvicorn.access")
    if not any(isinstance(known, GoAddressFilter) for known in access.filters):
        access.addFilter(GoAddressFilter())


async def _rejected(request: Request, error: Exception) -> JSONResponse:
    return JSONResponse({"detail": str(error)}, status_code=400)


async def _not_implemented(request: Request, error: Exception) -> JSONResponse:
    return JSONResponse({"detail": "Not implemented yet"}, status_code=501)


async def _unreachable(request: Request, error: Exception) -> JSONResponse:
    # A server the agent could not reach or read, such as one whose host key is being fetched.
    # The detail is written by the agent and never holds the address (SEC-04).
    detail = error.unknown.detail if isinstance(error, UnknownError) else ""
    return JSONResponse(
        {"detail": f"{error} ({detail})" if detail else str(error)}, status_code=502
    )


async def _unavailable(request: Request, error: Exception) -> JSONResponse:
    # A DatabaseError never holds the connection string, so its text may be logged.
    logger.warning(
        "%s %s failed with a database error: %s", request.method, request.url.path, error
    )
    return JSONResponse({"detail": DATABASE_UNAVAILABLE}, status_code=503)
