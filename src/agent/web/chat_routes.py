from collections.abc import AsyncIterator, Callable
from typing import Any

from fastapi import APIRouter, HTTPException
from fastapi.sse import EventSourceResponse, ServerSentEvent
from langgraph.checkpoint.base import BaseCheckpointSaver

from agent.application import Application
from agent.assistant import (
    Assistant,
    ConversationHistory,
    ConversationSummary,
    ModelFailureError,
    StreamEvent,
    StreamEventKind,
    Transcript,
)
from agent.checks import CheckError
from agent.probes import FactError
from agent.servers import ServerError
from agent.web.chat_message import ChatMessage
from agent.web.model_choice import ModelChoice
from agent.web.resume_request import ResumeRequest

Run = Callable[[Assistant], AsyncIterator[StreamEvent]]


def chat_router(application: Application, checkpointer: BaseCheckpointSaver[Any]) -> APIRouter:
    """Conversations, streamed as server-sent events while the model writes (WEB-01).

    Events come in order: text, tool_started and tool_finished, then one of done, model_failure
    or error. After model_failure the user picks a model and retries; none is picked for them
    (MDL-04). `resume` continues after the requests in `done`: it carries answers to questions,
    while the administrator decides on activation requests through the check routes (SRV-04).
    """
    router = APIRouter(prefix="/api/chat", tags=["chat"])
    history = ConversationHistory(checkpointer)

    @router.get("")
    async def conversations() -> list[ConversationSummary]:
        return await history.summaries()

    @router.get("/{thread_id}")
    async def transcript(thread_id: str) -> Transcript:
        found = await history.transcript(thread_id)
        if found is None:
            raise HTTPException(404, "No such conversation")
        return found

    @router.delete("/{thread_id}", status_code=204)
    async def delete(thread_id: str) -> None:
        await history.delete(thread_id)

    async def events(choice: ModelChoice, run: Run) -> AsyncIterator[ServerSentEvent]:
        try:
            assistant = application.assistant(choice.model, checkpointer, choice.effort)
            async for event in run(assistant):
                yield _encode(event)
        except ModelFailureError as error:
            failure = {"kind": str(error.kind), "reason": error.reason}
            yield ServerSentEvent(event="model_failure", data=failure)
        except (ValueError, ServerError, CheckError, FactError) as error:
            yield ServerSentEvent(event="error", data={"detail": str(error)})
        except NotImplementedError:
            yield ServerSentEvent(event="error", data={"detail": "Not implemented yet"})

    @router.post("/{thread_id}/messages", response_class=EventSourceResponse)
    async def send(thread_id: str, message: ChatMessage) -> AsyncIterator[ServerSentEvent]:
        async for event in events(message, lambda a: a.stream(thread_id, message.text)):
            yield event

    @router.post("/{thread_id}/retry", response_class=EventSourceResponse)
    async def retry(thread_id: str, choice: ModelChoice) -> AsyncIterator[ServerSentEvent]:
        async for event in events(choice, lambda a: a.stream_retry(thread_id)):
            yield event

    @router.post("/{thread_id}/resume", response_class=EventSourceResponse)
    async def resume(thread_id: str, request: ResumeRequest) -> AsyncIterator[ServerSentEvent]:
        run: Run = lambda a: a.stream_resume(thread_id, request.answers)
        async for event in events(request, run):
            yield event

    return router


def _encode(event: StreamEvent) -> ServerSentEvent:
    data: dict[str, Any]
    if event.kind is StreamEventKind.TEXT:
        data = {"text": event.text}
    elif event.reply is None:
        data = {"tool": event.tool}
    else:
        data = {"text": event.reply.text, "requests": list(event.reply.requests)}
    return ServerSentEvent(event=str(event.kind), data=data)
