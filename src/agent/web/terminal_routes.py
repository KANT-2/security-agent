from collections.abc import AsyncIterator
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from fastapi.sse import EventSourceResponse, ServerSentEvent

from agent.application import Application
from agent.remediation import RemediationError, TerminalEnd
from agent.users import User
from agent.web.error_body import error_body
from agent.web.page_access import PageAccess
from agent.web.page_error import PageError
from agent.web.terminal_info import TerminalInfo
from agent.web.terminal_input import TerminalInput
from agent.web.terminal_size import TerminalSize
from agent.web.work_routes import NO_ADMIN


def terminal_router(application: Application, access: PageAccess | None = None) -> APIRouter:
    """The shell an administrator opens on a server and types in (REM-02).

    Output comes as server-sent events and typing goes in requests of its own, so each passes the
    same guards as every other change: the page's host, its header and an administrator's session.
    A model has no part in it: no tool reaches these routes, and nothing here is put in a
    conversation.
    """
    page = access or PageAccess(application, production=False)
    router = APIRouter(prefix="/api", tags=["terminal"])
    terminals = application.terminals

    def actor(user: Annotated[User | None, Depends(page.admin)]) -> int:
        if user is None:
            raise PageError(403, NO_ADMIN, code="no_admin")
        return user.id

    Actor = Annotated[int, Depends(actor)]

    @router.post("/servers/{name}/terminals", status_code=201)
    async def open_terminal(name: str, size: TerminalSize, admin: Actor) -> TerminalInfo:
        """Open the work account's shell. It ends unless its output is read soon."""
        return TerminalInfo(id=await terminals.open(name, size.columns, size.rows, actor=admin))

    @router.get("/terminals/{terminal_id}/output", response_class=EventSourceResponse)
    async def output(
        terminal_id: UUID, admin: Actor, request: Request
    ) -> AsyncIterator[ServerSentEvent]:
        """`output` events with what the shell prints, then `closed` with why it is over.

        The shell ends when this is no longer read, and soon after the session that reads it does.
        """

        def signed_in() -> bool:
            try:
                return actor(page.admin(request)) == admin
            except PageError:
                return False

        try:
            async for piece in terminals.output(terminal_id, actor=admin, signed_in=signed_in):
                if isinstance(piece, TerminalEnd):
                    yield ServerSentEvent(event="closed", data={"reason": piece.value})
                else:
                    yield ServerSentEvent(event="output", data={"text": piece})
        except RemediationError as error:
            yield ServerSentEvent(event="error", data=error_body(str(error), code=error.code))

    @router.post("/terminals/{terminal_id}/input", status_code=204)
    async def type_in(terminal_id: UUID, typed: TerminalInput, admin: Actor) -> None:
        terminals.write(terminal_id, typed.text, actor=admin)

    @router.post("/terminals/{terminal_id}/size", status_code=204)
    async def resize(terminal_id: UUID, size: TerminalSize, admin: Actor) -> None:
        terminals.resize(terminal_id, size.columns, size.rows, actor=admin)

    @router.delete("/terminals/{terminal_id}", status_code=204)
    async def close(terminal_id: UUID, admin: Actor) -> None:
        await terminals.close(terminal_id, actor=admin)

    return router
