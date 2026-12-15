from collections.abc import AsyncIterator, Mapping
from typing import Any

from langchain.agents import create_agent
from langchain_core.messages import AIMessage, ToolMessage
from langchain_core.runnables import RunnableConfig
from langchain_core.tools import BaseTool
from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.types import Command

from agent.assistant.model_failure_middleware import ModelFailureMiddleware
from agent.assistant.reasoning_effort_middleware import ReasoningEffortMiddleware
from agent.assistant.redaction_middleware import RedactionMiddleware
from agent.assistant.redactor import Redactor
from agent.assistant.reply import Reply
from agent.assistant.stream_event import StreamEvent
from agent.assistant.stream_event_kind import StreamEventKind
from agent.assistant.system_prompt import SYSTEM_PROMPT
from agent.models import chosen_effort_settings, create_model


class Assistant:
    """Conversations with the model the user picked. There is no default model (MDL-01).

    To continue a conversation with another model, create an Assistant with the same checkpointer.
    Every method raises ModelFailureError if the model refuses or fails; the stream_* methods raise
    it while iterating, after the events that came before the failure.
    """

    def __init__(
        self,
        model: str,
        tools: list[BaseTool],
        redactor: Redactor,
        checkpointer: BaseCheckpointSaver[Any],
        effort: str | None = None,
    ) -> None:
        """effort is the reasoning effort the user chose among the model's levels. Without it the
        model runs at its own default. It is a setting of each call: the model stays the one the
        user picked (MDL-01)."""
        chat_model = create_model(model)
        self._agent = create_agent(
            chat_model,
            tools,
            system_prompt=SYSTEM_PROMPT,
            # Redaction runs first, so nothing after it sees an address (SEC-04).
            middleware=[
                RedactionMiddleware(redactor),
                ReasoningEffortMiddleware(chosen_effort_settings(model, chat_model, effort)),
                ModelFailureMiddleware(),
            ],
            checkpointer=checkpointer,
        )

    async def ask(self, thread_id: str, message: str) -> Reply:
        return await _reply(self.stream(thread_id, message))

    async def retry(self, thread_id: str) -> Reply:
        """Answer the last message again after a failure, usually with another model."""
        return await _reply(self.stream_retry(thread_id))

    async def resume(self, thread_id: str, answers: Mapping[str, Any] | None = None) -> Reply:
        """Continue after the user has settled the requests of the last reply."""
        return await _reply(self.stream_resume(thread_id, answers))

    def stream(self, thread_id: str, message: str) -> AsyncIterator[StreamEvent]:
        """Answer a message while it is being written (WEB-01). The last event has the reply."""
        return self._stream(thread_id, {"messages": [("user", message)]})

    def stream_retry(self, thread_id: str) -> AsyncIterator[StreamEvent]:
        return self._stream(thread_id, None)

    async def stream_resume(
        self, thread_id: str, answers: Mapping[str, Any] | None = None
    ) -> AsyncIterator[StreamEvent]:
        """Answer every pending request at once, by its id. Only pending ids are used, and one
        without an answer gets None. Answers to activation requests decide nothing (SRV-04)."""
        state = await self._agent.aget_state(self._config(thread_id))
        given = answers or {}
        resume = {pending.id: given.get(pending.id) for pending in state.interrupts}
        async for event in self._stream(thread_id, Command(resume=resume)):
            yield event

    async def _stream(self, thread_id: str, value: Any) -> AsyncIterator[StreamEvent]:
        config = self._config(thread_id)
        requests: list[dict[str, Any]] = []
        modes = ["messages", "updates"]
        async for mode, data in self._agent.astream(value, config, stream_mode=modes):
            if mode == "messages":
                message, _ = data
                if isinstance(message, AIMessage) and message.text:
                    yield StreamEvent(StreamEventKind.TEXT, text=message.text)
                continue
            for node, update in data.items():
                if node == "__interrupt__":
                    requests.extend({"id": pending.id, **pending.value} for pending in update)
                elif isinstance(update, dict):
                    for event in _tool_events(update.get("messages", [])):
                        yield event
        if requests:
            reply = Reply(requests=tuple(requests))
        else:
            state = await self._agent.aget_state(config)
            reply = Reply(state.values["messages"][-1].text)
        yield StreamEvent(StreamEventKind.DONE, reply=reply)

    @staticmethod
    def _config(thread_id: str) -> RunnableConfig:
        return {"configurable": {"thread_id": thread_id}}


def _tool_events(messages: list[Any]) -> list[StreamEvent]:
    events = []
    for message in messages:
        if isinstance(message, AIMessage):
            for call in message.tool_calls:
                events.append(StreamEvent(StreamEventKind.TOOL_STARTED, tool=call["name"]))
        elif isinstance(message, ToolMessage):
            events.append(StreamEvent(StreamEventKind.TOOL_FINISHED, tool=message.name or ""))
    return events


async def _reply(events: AsyncIterator[StreamEvent]) -> Reply:
    async for event in events:
        if event.reply is not None:
            return event.reply
    raise RuntimeError("The stream ended without a reply")
