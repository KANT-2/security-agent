import logging
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.memory import InMemorySaver

from agent.application import Application
from agent.checks import CheckError
from agent.models import ModelAvailability
from agent.probes import FactError
from agent.remediation import RemediationError
from agent.results import UnknownError
from agent.servers import ServerError
from agent.storage import DatabaseError
from agent.users import LoginOutcome, SignInError, UserError
from agent.web.auth_routes import auth_router
from agent.web.body_size_limit import BodySizeLimit
from agent.web.chat_routes import DATABASE_UNAVAILABLE, chat_router
from agent.web.check_routes import check_router
from agent.web.classification_routes import classification_router
from agent.web.content_security_policy import ContentSecurityPolicy
from agent.web.error_body import error_body
from agent.web.go_address_filter import GO, GoAddressFilter
from agent.web.loop_watch import LoopWatch
from agent.web.model_routes import model_router
from agent.web.overview_routes import overview_router
from agent.web.page_access import PageAccess
from agent.web.page_error import PageError
from agent.web.request_guard import RequestGuard
from agent.web.server_routes import server_router
from agent.web.settings_routes import settings_router
from agent.web.suppression_routes import suppression_router
from agent.web.terminal_routes import terminal_router
from agent.web.user_routes import user_router
from agent.web.vulnerability_routes import vulnerability_router
from agent.web.work_routes import work_router

LOCAL_HOSTS = ("127.0.0.1", "localhost")

# A refused sign-in is told by its status, the same for every wrong part (WEB-01).
SIGN_IN_STATUS = {
    LoginOutcome.WRONG: 401,
    LoginOutcome.LOCKED: 429,
    LoginOutcome.PENDING: 403,
    LoginOutcome.DISABLED: 403,
}

logger = logging.getLogger(__name__)


def create_app(
    application: Application,
    *,
    frontend: Path | None = None,
    hosts: Sequence[str] = LOCAL_HOSTS,
    checkpointer: BaseCheckpointSaver[Any] | None = None,
    scan_hours: float | None = None,
    scan_channels: Sequence[str] = (),
    production: bool = True,
) -> FastAPI:
    """Build the web app (WEB-01). It listens on this computer; others reach it through a proxy
    in front that gives HTTPS.

    In `production` every API but signing in needs a signed-in user, and the administrator's APIs
    an administrator: servers, running approved commands, check activation, reading as root, users and suppressions. Each
    user sees only their own conversations and settings. Without it, for developing on this
    computer, nobody signs in and the page stands for the first administrator
    (VULN_AGENT_PRODUCTION=false).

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

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        async with LoopWatch().watching(), availability.lifespan(app):
            yield

    app = FastAPI(title="vuln-agent", docs_url=None, redoc_url=None, lifespan=lifespan)
    app.add_middleware(BodySizeLimit)
    # A host name beside this computer's is one the administrator chose to let in.
    local_only = not production and set(hosts) <= set(LOCAL_HOSTS)
    app.add_middleware(RequestGuard, hosts=hosts, local_only=local_only)
    app.add_middleware(ContentSecurityPolicy)
    for error in (ServerError, CheckError, FactError, RemediationError, ValueError):
        app.add_exception_handler(error, _rejected)
    app.add_exception_handler(SignInError, _refused_sign_in)
    app.add_exception_handler(PageError, _page_error)
    app.add_exception_handler(UserError, _rejected)
    app.add_exception_handler(NotImplementedError, _not_implemented)
    app.add_exception_handler(DatabaseError, _unavailable)
    app.add_exception_handler(UnknownError, _unreachable)
    if checkpointer is None:
        checkpointer = InMemorySaver()
    access = PageAccess(application, production)
    signed_in = [Depends(access.user)]
    admin = [Depends(access.admin)]
    app.include_router(auth_router(application, access))
    app.include_router(
        chat_router(
            application,
            checkpointer,
            availability,
            scan_hours,
            scan_channels=scan_channels,
            access=access,
        ),
        dependencies=signed_in,
    )
    app.include_router(
        settings_router(application, scan_hours, scan_channels, access), dependencies=signed_in
    )
    app.include_router(check_router(application, access), dependencies=signed_in)
    app.include_router(overview_router(application), dependencies=admin)
    app.include_router(server_router(application, access, scan_channels), dependencies=admin)
    app.include_router(model_router(availability), dependencies=signed_in)
    app.include_router(vulnerability_router(application), dependencies=signed_in)
    app.include_router(user_router(application, access), dependencies=admin)
    app.include_router(classification_router(application, access), dependencies=admin)
    app.include_router(suppression_router(application, access), dependencies=admin)
    app.include_router(work_router(application, access), dependencies=admin)
    app.include_router(terminal_router(application, access), dependencies=admin)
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
    return JSONResponse(error_body(str(error), getattr(error, "code", "")), status_code=400)


async def _page_error(request: Request, error: Exception) -> JSONResponse:
    assert isinstance(error, PageError)
    return JSONResponse(error_body(error.detail, error.code), status_code=error.status_code)


async def _refused_sign_in(request: Request, error: Exception) -> JSONResponse:
    # The outcome lets the page say why in its own language; what was wrong is never told.
    outcome = error.outcome if isinstance(error, SignInError) else LoginOutcome.WRONG
    return JSONResponse(
        {"detail": str(error), "outcome": outcome.value}, status_code=SIGN_IN_STATUS[outcome]
    )


async def _not_implemented(request: Request, error: Exception) -> JSONResponse:
    return JSONResponse(error_body("Not implemented yet", code="not_implemented"), status_code=501)


async def _unreachable(request: Request, error: Exception) -> JSONResponse:
    # A server the agent could not reach or read, such as one whose host key is being fetched.
    # The detail is written by the agent and never holds the address (SEC-04).
    # The reason lets the page say why in its own words, as it does for an unknown result (CHK-04).
    assert isinstance(error, UnknownError)
    detail = error.unknown.detail
    body = error_body(f"{error} ({detail})" if detail else str(error))
    return JSONResponse({**body, "reason": error.unknown.reason.value}, status_code=502)


async def _unavailable(request: Request, error: Exception) -> JSONResponse:
    # A DatabaseError never holds the connection string, so its text may be logged.
    logger.warning(
        "%s %s failed with a database error: %s", request.method, request.url.path, error
    )
    return JSONResponse(
        error_body(DATABASE_UNAVAILABLE, code="database_unavailable"), status_code=503
    )
