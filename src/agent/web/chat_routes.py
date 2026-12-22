import asyncio
import logging
from collections.abc import AsyncIterator, Callable, Sequence
from contextlib import aclosing
from dataclasses import replace
from datetime import timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.sse import EventSourceResponse, ServerSentEvent
from langgraph.checkpoint.base import BaseCheckpointSaver
from starlette.concurrency import run_in_threadpool

from agent.application import Application
from agent.assistant import (
    ConversationBusyError,
    ConversationHistory,
    Conversations,
    ConversationSummary,
    EventKind,
    StreamEvent,
    Transcript,
    Turn,
)
from agent.checks import CheckError
from agent.models import ModelAvailability, is_offered
from agent.probes import FactError
from agent.servers import ServerError
from agent.storage import DatabaseError
from agent.users import User
from agent.web.chat_message import ChatMessage
from agent.web.error_body import error_body
from agent.web.main_conversation_info import MainConversationInfo
from agent.web.model_choice import ModelChoice
from agent.web.new_conversation import NewConversation
from agent.web.page_access import ADMIN_ONLY, PageAccess
from agent.web.page_error import PageError
from agent.web.resume_request import ResumeRequest
from agent.web.scan_activity import ScanActivity
from agent.web.work_conversation_form import WorkConversationForm

Run = Callable[[Turn, int | None], AsyncIterator[StreamEvent]]

# What the browser is told of a database error. The error's own text stays in the server's log.
DATABASE_UNAVAILABLE = "Could not reach the database. Try again later."
BUSY = "This conversation is still answering. Wait for it to finish."
NO_USER = "There is no administrator yet. Make one with: vuln-agent user create-admin LOGIN"
MAIN_KEPT = "The main conversation keeps the results of scheduled scans and cannot be deleted."
NO_CONVERSATION = "No such conversation"
MODEL_UNAVAILABLE = "The selected model is unavailable. Please choose another model."

# How often an open page's main conversation is looked at for new results (WEB-02).
POLL_SECONDS = 5.0

logger = logging.getLogger(__name__)


def chat_router(
    application: Application,
    checkpointer: BaseCheckpointSaver[Any],
    availability: ModelAvailability,
    scan_hours: float | None = None,
    poll_seconds: float = POLL_SECONDS,
    scan_channels: Sequence[str] = (),
    access: PageAccess | None = None,
) -> APIRouter:
    """Conversations, streamed as server-sent events while the model writes (WEB-01).

    The events are those of the assistant (docs/design/server-setup.md): text, tool_start and
    tool_end, then activation_request or model_failure, and always end last. After model_failure
    the user picks a model and retries; none is picked for them (MDL-04). `resume` continues after
    the requests of activation_request: it carries answers to questions, while the administrator
    decides on activation requests through the check routes (SRV-04). An error event, with no end
    after it, stands for anything else that stopped the turn, such as a turn of the same
    conversation that is still running or a database that could not be reached.

    The user's main conversation (WEB-02) is where scheduled scans post results. It is not
    listed with the others, cannot be deleted, and its transcript holds the results. Its first
    message after new results gives them to the model. `/main/events` tells an open page,
    every `poll_seconds`, when a result is posted or the scheduled scan's state changes; the
    scan may run in another process. `scan_hours` is how often this server runs scheduled
    scans, or None when it runs none, and `scan_channels` the channels that tell their results.

    Each user lists, opens, deletes and continues only their own conversations (WEB-01): a
    conversation is the user's whose record says so, and the page makes that record when it
    makes the conversation. Another user's is answered as one that does not exist. In
    development, where the page stands for the first administrator, every conversation is
    theirs. Without `access` the page is in development.
    """
    router = APIRouter(prefix="/api/chat", tags=["chat"])
    history = ConversationHistory(checkpointer)
    conversations = application.conversations(checkpointer)
    records = application.conversation_records
    if access is None:
        access = PageAccess(application, production=False)
    page = access

    def own(thread_id: str, user: Annotated[User | None, Depends(page.user)]) -> User | None:
        """The page's user, if the conversation is theirs. 404 for another user's (WEB-01)."""
        if page.production:
            record = records.get(thread_id)
            if user is None or record is None or record.user_id != user.id:
                raise PageError(404, NO_CONVERSATION, code="conversation_missing")
            if record.work_server is not None and not user.is_admin:
                # Whoever made it was an administrator, and is not one any more (REM-01).
                raise PageError(403, ADMIN_ONLY, code="admin_only")
        return user

    PageUser = Annotated[User | None, Depends(page.user)]
    Owner = Annotated[User | None, Depends(own)]

    mains = application.main_conversations

    def main_info(user: int) -> MainConversationInfo:
        conversation = mains.of(user)
        return MainConversationInfo(
            thread_id=conversation.thread_id,
            latest_result_id=mains.latest(conversation),
            activity=_activity(application, user, scan_hours, scan_channels),
        )

    def listed(user: User | None) -> set[str] | None:
        """The threads the user may list, or None for all of them in development."""
        if not page.production or user is None:
            return None
        return {r.thread_id for r in records.of_user(user.id) if r.archived_at is None}

    @router.get("")
    async def summaries(user: PageUser) -> list[ConversationSummary]:
        main = await run_in_threadpool(mains.threads)
        mine = await run_in_threadpool(listed, user)
        work = await run_in_threadpool(records.work_servers)
        admin = not page.production or (user is not None and user.is_admin)
        return [
            replace(summary, work_server=work.get(summary.thread_id))
            for summary in await history.summaries()
            if summary.thread_id not in main
            and (mine is None or summary.thread_id in mine)
            and (admin or summary.thread_id not in work)
        ]

    @router.get("/main")
    async def main(user: PageUser) -> MainConversationInfo:
        """404 until there is a user for the page (WEB-01): results have nobody to go to."""
        if user is None:
            raise PageError(404, NO_USER, code="no_admin")
        return await run_in_threadpool(main_info, user.id)

    @router.get("/main/events", response_class=EventSourceResponse)
    async def main_events(user: PageUser, request: Request) -> AsyncIterator[ServerSentEvent]:
        """A `main` event with the main conversation's info at once, and whenever it changes.

        The stream ends when the user's session does, as when they sign out or are disabled.
        """
        if user is None:
            yield ServerSentEvent(event="error", data=error_body(NO_USER, code="no_admin"))
            return
        told = None
        while True:
            try:
                await run_in_threadpool(page.user, request)
                info = await run_in_threadpool(main_info, user.id)
            except HTTPException as refused:
                yield ServerSentEvent(event="error", data={"detail": refused.detail})
                return
            except DatabaseError as error:
                logger.warning("Could not read the main conversation: %s", error)
            else:
                if info != told:
                    yield ServerSentEvent(event="main", data=jsonable_encoder(info))
                    told = info
            if not await _pause(poll_seconds):
                return

    @router.post("")
    async def create(user: PageUser) -> NewConversation:
        """A conversation id made by the server: the browser does not choose one (#48).

        In production its record is made now with its user, so it is theirs from the start; its
        first turn gives it a title (WEB-01).
        """
        thread_id = Conversations.new_thread()
        if page.production and user is not None:
            await run_in_threadpool(records.start, user.id, thread_id, "")
        return NewConversation(id=thread_id)

    @router.post("/work")
    def create_work(
        form: WorkConversationForm, admin: Annotated[User | None, Depends(page.admin)]
    ) -> NewConversation:
        """A remediation conversation for one server with a work account (REM-01).

        Only an administrator makes one. Its server is recorded now and never changes, and it is
        the only kind of conversation whose model can propose commands.
        """
        if admin is None:
            raise PageError(403, NO_USER, code="no_admin")
        return NewConversation(id=application.start_work_conversation(form.server, actor=admin.id))

    @router.get("/{thread_id}")
    async def transcript(thread_id: str, user: Owner) -> Transcript:
        record = await run_in_threadpool(records.get, thread_id)
        results = []
        if record is not None and record.main:
            results = await run_in_threadpool(mains.results, record)
        found = await history.transcript(thread_id, results)
        if found is None and record is not None and record.main:
            # A main conversation is there before anything is posted in it.
            return Transcript(thread_id, "", ())
        work_server = record.work_server if record is not None else None
        if found is None and work_server is not None and record.archived_at is None:
            # Made for its server before its first message (REM-01).
            return Transcript(thread_id, "", (), work_server=work_server)
        if found is None:
            raise PageError(404, NO_CONVERSATION, code="conversation_missing")
        return replace(found, work_server=work_server)

    @router.delete("/{thread_id}", status_code=204)
    async def delete(thread_id: str, user: Owner) -> None:
        """409 while a turn of it runs: that turn would save the conversation again (#46).

        Its record is only archived: the messages, tool calls and model calls stay (#69). A main
        conversation is not deleted: the results posted there have no other place (WEB-02).
        """
        if thread_id in await run_in_threadpool(mains.threads):
            raise PageError(409, MAIN_KEPT, code="main_kept")
        try:
            with conversations.held(thread_id):
                await history.delete(thread_id)
                await run_in_threadpool(application.archive_conversation, thread_id)
        except ConversationBusyError:
            raise PageError(409, BUSY, code="conversation_busy") from None

    async def events(
        thread_id: str, choice: ModelChoice, run: Run, owner: User | None
    ) -> AsyncIterator[ServerSentEvent]:
        """`run` gets the turn and the page's user."""
        try:
            if not is_offered(choice.model) or not availability.available(choice.model):
                yield ServerSentEvent(
                    event="error", data=error_body(MODEL_UNAVAILABLE, code="model_unavailable")
                )
                return
            # The signed-in user, or in development the first administrator (WEB-01).
            user = owner.id if owner else None
            record = await run_in_threadpool(records.get, thread_id)
            turn = conversations.start(
                choice.model,
                thread_id,
                choice.effort,
                user=user,
                work_server=record.work_server if record is not None else None,
            )
            # Closing the stream, as when the browser goes away, stops the turn (#48).
            async with aclosing(run(turn, user)) as stream:
                async for event in stream:
                    yield _encode(event)
        except ConversationBusyError:
            yield ServerSentEvent(event="error", data=error_body(BUSY, code="conversation_busy"))
        except (ValueError, ServerError, CheckError, FactError) as error:
            body = error_body(str(error), code=getattr(error, "code", ""))
            yield ServerSentEvent(event="error", data=body)
        except NotImplementedError:
            body = error_body("Not implemented yet", code="not_implemented")
            yield ServerSentEvent(event="error", data=body)
        except DatabaseError as error:
            # Conversations are kept in the database, so it can fail during a turn (#46).
            logger.warning("Turn stopped by a database error: %s", error)
            body = error_body(DATABASE_UNAVAILABLE, code="database_unavailable")
            yield ServerSentEvent(event="error", data=body)

    @router.post("/{thread_id}/messages", response_class=EventSourceResponse)
    async def send(
        thread_id: str, message: ChatMessage, owner: Owner
    ) -> AsyncIterator[ServerSentEvent]:
        async def asked(turn: Turn, user: int | None) -> AsyncIterator[StreamEvent]:
            # In the main conversation, the results posted since its last turn go first (WEB-02).
            results = []
            if user is not None:
                try:
                    results = await run_in_threadpool(mains.undelivered, user, thread_id)
                except BaseException:
                    # The turn has not begun, so nothing else lets the conversation go.
                    turn.close()
                    raise
            async with aclosing(turn.ask(message.text, results)) as stream:
                async for event in stream:
                    yield event

        async for event in events(thread_id, message, asked, owner):
            yield event

    @router.post("/{thread_id}/retry", response_class=EventSourceResponse)
    async def retry(
        thread_id: str, choice: ModelChoice, owner: Owner
    ) -> AsyncIterator[ServerSentEvent]:
        async for event in events(thread_id, choice, lambda turn, user: turn.retry(), owner):
            yield event

    @router.post("/{thread_id}/resume", response_class=EventSourceResponse)
    async def resume(
        thread_id: str, request: ResumeRequest, owner: Owner
    ) -> AsyncIterator[ServerSentEvent]:
        async for event in events(
            thread_id, request, lambda turn, user: turn.resume(request.answers), owner
        ):
            yield event

    return router


async def _pause(seconds: float) -> bool:
    """Wait before looking again, and go on. The page closing the stream ends it instead."""
    await asyncio.sleep(seconds)
    return True


def _activity(
    application: Application, user: int, scan_hours: float | None, channels: Sequence[str]
) -> ScanActivity:
    latest = application.scan_runs.latest()
    paused = scan_hours is not None and not application.scheduled_scan.can_tell(channels)
    next_at = None
    if scan_hours is not None and latest is not None and not paused:
        next_at = latest.started_at + timedelta(hours=scan_hours)
    return ScanActivity(
        servers=len(application.servers.all()),
        interval_hours=scan_hours,
        running=latest is not None and latest.ended_at is None,
        next_at=next_at,
        last_started_at=latest.started_at if latest else None,
        last_ended_at=latest.ended_at if latest else None,
        last_failure=latest.failure if latest else "",
        receiving=application.result_deliveries.receives(user),
        paused=paused,
    )


def _encode(event: StreamEvent) -> ServerSentEvent:
    data: dict[str, Any]
    match event.kind:
        case EventKind.TEXT | EventKind.THINKING:
            data = {"text": event.text}
        case EventKind.TOOL_START:
            data = {"tool": event.tool}
        case EventKind.TOOL_END:
            outcome = event.outcome.value if event.outcome is not None else None
            data = {"tool": event.tool, "outcome": outcome}
        case EventKind.ACTIVATION_REQUEST:
            data = {"requests": list(event.activation_requests)}
        case EventKind.MODEL_FAILURE:
            data = {"kind": str(event.failure), "reason": event.reason}
        case EventKind.END:
            # The verdicts of code, shown as they are whatever the model wrote (AGT-03).
            reports = jsonable_encoder(list(event.reports))
            data = {
                "reports": reports,
                "stop_reason": event.stop_reason,
                "contradicts": event.contradicts,
            }
    return ServerSentEvent(event=str(event.kind), data=data)
