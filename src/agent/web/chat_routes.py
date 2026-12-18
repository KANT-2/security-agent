import logging
from collections.abc import AsyncIterator, Callable
from contextlib import aclosing
from typing import Any

from fastapi import APIRouter, HTTPException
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
from agent.models import ModelAvailability
from agent.probes import FactError
from agent.servers import ServerError
from agent.storage import DatabaseError
from agent.web.chat_message import ChatMessage
from agent.web.model_choice import ModelChoice
from agent.web.new_conversation import NewConversation
from agent.web.resume_request import ResumeRequest

Run = Callable[[Turn], AsyncIterator[StreamEvent]]

# What the browser is told of a database error. The error's own text stays in the server's log.
DATABASE_UNAVAILABLE = "Could not reach the database. Try again later."
BUSY = "This conversation is still answering. Wait for it to finish."

logger = logging.getLogger(__name__)


def chat_router(
    application: Application,
    checkpointer: BaseCheckpointSaver[Any],
    availability: ModelAvailability,
) -> APIRouter:
    """Conversations, streamed as server-sent events while the model writes (WEB-01).

    The events are those of the assistant (docs/design/server-setup.md): text, tool_start and
    tool_end, then activation_request or model_failure, and always end last. After model_failure
    the user picks a model and retries; none is picked for them (MDL-04). `resume` continues after
    the requests of activation_request: it carries answers to questions, while the administrator
    decides on activation requests through the check routes (SRV-04). An error event, with no end
    after it, stands for anything else that stopped the turn, such as a turn of the same
    conversation that is still running or a database that could not be reached.
    """
    router = APIRouter(prefix="/api/chat", tags=["chat"])
    history = ConversationHistory(checkpointer)
    conversations = application.conversations(checkpointer)

    @router.get("")
    async def summaries() -> list[ConversationSummary]:
        return await history.summaries()

    @router.post("")
    async def create() -> NewConversation:
        """A conversation id made by the server: the browser does not choose one (#48)."""
        return NewConversation(id=Conversations.new_thread())

    @router.get("/{thread_id}")
    async def transcript(thread_id: str) -> Transcript:
        found = await history.transcript(thread_id)
        if found is None:
            raise HTTPException(404, "No such conversation")
        return found

    @router.delete("/{thread_id}", status_code=204)
    async def delete(thread_id: str) -> None:
        """409 while a turn of it runs: that turn would save the conversation again (#46).

        Its record is only archived: the messages, tool calls and model calls stay (#69).
        """
        try:
            with conversations.held(thread_id):
                await history.delete(thread_id)
                application.archive_conversation(thread_id)
        except ConversationBusyError:
            raise HTTPException(409, BUSY) from None

    async def events(
        thread_id: str, choice: ModelChoice, run: Run
    ) -> AsyncIterator[ServerSentEvent]:
        try:
            if not availability.available(choice.model):
                raise ValueError("The selected model is unavailable. Please choose another model.")
            # Until sign-in is decided, the page stands for the first administrator (WEB-01).
            user = await run_in_threadpool(application.page_user)
            turn = conversations.start(choice.model, thread_id, choice.effort, user=user)
            # Closing the stream, as when the browser goes away, stops the turn (#48).
            async with aclosing(run(turn)) as stream:
                async for event in stream:
                    yield _encode(event)
        except ConversationBusyError:
            yield ServerSentEvent(event="error", data={"detail": BUSY})
        except (ValueError, ServerError, CheckError, FactError) as error:
            yield ServerSentEvent(event="error", data={"detail": str(error)})
        except NotImplementedError:
            yield ServerSentEvent(event="error", data={"detail": "Not implemented yet"})
        except DatabaseError as error:
            # Conversations are kept in the database, so it can fail during a turn (#46).
            logger.warning("Turn stopped by a database error: %s", error)
            yield ServerSentEvent(event="error", data={"detail": DATABASE_UNAVAILABLE})

    @router.post("/{thread_id}/messages", response_class=EventSourceResponse)
    async def send(thread_id: str, message: ChatMessage) -> AsyncIterator[ServerSentEvent]:
        async for event in events(thread_id, message, lambda turn: turn.ask(message.text)):
            yield event

    @router.post("/{thread_id}/retry", response_class=EventSourceResponse)
    async def retry(thread_id: str, choice: ModelChoice) -> AsyncIterator[ServerSentEvent]:
        async for event in events(thread_id, choice, lambda turn: turn.retry()):
            yield event

    @router.post("/{thread_id}/resume", response_class=EventSourceResponse)
    async def resume(thread_id: str, request: ResumeRequest) -> AsyncIterator[ServerSentEvent]:
        async for event in events(thread_id, request, lambda turn: turn.resume(request.answers)):
            yield event

    return router


def _encode(event: StreamEvent) -> ServerSentEvent:
    data: dict[str, Any]
    match event.kind:
        case EventKind.TEXT:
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
            data = {"reports": reports, "stop_reason": event.stop_reason}
    return ServerSentEvent(event=str(event.kind), data=data)
