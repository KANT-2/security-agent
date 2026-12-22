import asyncio
from collections.abc import AsyncGenerator, Awaitable, Callable, Mapping, Sequence
from contextlib import aclosing
from typing import Any

from langchain.agents import create_agent
from langchain_core.messages import (
    AIMessage,
    AIMessageChunk,
    AnyMessage,
    HumanMessage,
    ToolCall,
    ToolMessage,
)
from langchain_core.runnables import RunnableConfig
from langchain_core.tools import BaseTool
from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.types import Command

from agent.assistant.call_timing_middleware import CallTimingMiddleware
from agent.assistant.compaction_middleware import CompactionMiddleware
from agent.assistant.conversation_recorder import ConversationRecorder
from agent.assistant.event_kind import EventKind
from agent.assistant.guide_book import GuideBook
from agent.assistant.hook_model import HookModel
from agent.assistant.model_calls_middleware import ModelCallsMiddleware
from agent.assistant.model_failure_error import ModelFailureError
from agent.assistant.model_failure_middleware import ModelFailureMiddleware
from agent.assistant.posted_result import PostedResult
from agent.assistant.prompt_builder import PromptBuilder
from agent.assistant.reasoning_effort_middleware import ReasoningEffortMiddleware
from agent.assistant.redaction_middleware import RedactionMiddleware
from agent.assistant.redactor import Redactor
from agent.assistant.registry import POST_HOOKS, PRE_HOOKS
from agent.assistant.reply import Reply
from agent.assistant.results_message import results_message
from agent.assistant.safety_claims import SafetyClaims
from agent.assistant.stream_event import StreamEvent
from agent.assistant.summarizer import Summarizer
from agent.assistant.system_prompt import ROLE
from agent.assistant.system_prompt_middleware import SystemPromptMiddleware
from agent.assistant.task_context import CURRENT_TASK, TaskContext
from agent.assistant.task_end import TaskEnd
from agent.assistant.task_outcome import TaskOutcome
from agent.assistant.task_runner import TaskRunner
from agent.assistant.task_start import TaskStart
from agent.assistant.tool_outcome import ToolOutcome
from agent.assistant.tool_result_middleware import ToolResultMiddleware
from agent.assistant.tools import guide_tool, preference_tool
from agent.assistant.verdict_middleware import VerdictMiddleware
from agent.models import (
    ModelTask,
    chosen_effort_settings,
    conversation_settings,
    create_model,
    effort_settings,
)
from agent.storage import DatabaseError
from agent.users import PreferenceStore


class Assistant:
    """Conversations with the model the user picked. There is no default model (MDL-01).

    To continue a conversation with another model, create an Assistant with the same checkpointer.
    Every method raises ModelFailureError if the model refuses or fails. Each turn runs between
    the prehooks and posthooks of the chat task (#45).

    `effort` is the reasoning effort the user picked among the model's levels (MDL-01). It is a
    setting of each call of the conversation, hooks included; without it the model runs at its
    own default. Summaries keep the effort of their own task.

    With `preferences`, the assistant remembers how each user wants answers (#47). `user` is the
    user of a turn, given by the web server and never chosen by the model: their saved
    settings go into the prompt, and the remember_preference tool saves for them. A turn without
    a user remembers nothing.

    With `records`, each turn of a user is stored with its tool and model calls (#69).
    A turn without a user is not stored.

    With `guides`, the assistant can read the guides to using this product when asked how to do
    something in it (#113). The system prompt lists their names and descriptions only.

    `role` is the first section of the system prompt, for a remediation conversation (REM-01).
    """

    def __init__(
        self,
        model: str,
        tools: list[BaseTool],
        redactor: Redactor,
        checkpointer: BaseCheckpointSaver[Any],
        effort: str | None = None,
        *,
        preferences: PreferenceStore | None = None,
        records: ConversationRecorder | None = None,
        guides: GuideBook | None = None,
        role: str = ROLE,
    ) -> None:
        if preferences is not None:
            tools = [*tools, preference_tool(preferences)]
        listed = guides.descriptions() if guides is not None else {}
        if listed:
            tools = [*tools, guide_tool(guides)]
        chat_model = create_model(model)
        chat_effort = chosen_effort_settings(model, chat_model, effort)
        summary_effort = effort_settings(model, chat_model, ModelTask.SUMMARIZE)
        # The level as the user picked it from the profile, for the record (#69).
        chat_level = effort if chat_effort else None
        summary_level = ModelTask.SUMMARIZE.effort if summary_effort else None
        summary_model = HookModel(
            chat_model.bind(**summary_effort),
            redactor,
            task=ModelTask.SUMMARIZE,
            effort=summary_level,
        )
        summarizer = Summarizer(summary_model, redactor)
        self._model = model
        self._redactor = redactor
        self._preferences = preferences
        self._records = records
        self._agent = create_agent(
            chat_model,
            tools,
            # Redaction runs right after the prompt is built, so nothing after it sees an address
            # (SEC-04). Tool results are made clear inside it, so their new text is redacted too.
            middleware=[
                ModelCallsMiddleware(),
                CompactionMiddleware(chat_model, summarizer.summarize),
                SystemPromptMiddleware(PromptBuilder(tools, guides=listed, role=role)),
                RedactionMiddleware(redactor),
                ToolResultMiddleware(),
                ReasoningEffortMiddleware(conversation_settings(model, chat_model, effort)),
                CallTimingMiddleware(chat_level),
                ModelFailureMiddleware(),
                VerdictMiddleware(),
            ],
            checkpointer=checkpointer,
            context_schema=TaskContext,
        )
        self._runner = TaskRunner(
            PRE_HOOKS.get(ModelTask.CHAT, ()),
            POST_HOOKS.get(ModelTask.CHAT, ()),
            HookModel(chat_model.bind(**chat_effort), redactor, effort=chat_level),
        )

    async def ask(
        self,
        thread_id: str,
        message: str,
        *,
        user: int | None = None,
        results: Sequence[tuple[int, PostedResult]] = (),
    ) -> Reply:
        """Answer the user's message.

        The message is redacted before it enters the conversation, so the model, the hooks and the
        stored conversation all see the same redacted text (#46). `results` are those posted in a
        main conversation since its last turn, by id (WEB-02): they go in just before the message.
        """
        value, text = await asyncio.to_thread(self._input, message, results)
        return await self._run(thread_id, value, text, user=user)

    async def retry(self, thread_id: str, *, user: int | None = None) -> Reply:
        """Answer the last message again after a failure, usually with another model."""
        return await self._run(thread_id, None, user=user)

    async def resume(
        self, thread_id: str, answers: Mapping[str, Any] | None = None, *, user: int | None = None
    ) -> Reply:
        """Continue after the user has settled the requests of the last reply.

        Every pending request is answered at once. An activation request's answer carries no
        decision: the tool reads it from the store (SRV-04). `answers` holds the answers to
        questions by request id; ids that are not pending are ignored.
        """
        return await self._run(thread_id, await self._resume_value(thread_id, answers), user=user)

    async def stream_ask(
        self,
        thread_id: str,
        message: str,
        *,
        user: int | None = None,
        results: Sequence[tuple[int, PostedResult]] = (),
    ) -> AsyncGenerator[StreamEvent, None]:
        """Like ask, as events while the turn runs (#48). A failure is an event, not an error.

        END is the last event. Closing the events before it stops the turn.
        """
        value, text = await asyncio.to_thread(self._input, message, results)
        async with aclosing(self._streamed(thread_id, value, text, user=user)) as events:
            async for event in events:
                yield event

    def _input(
        self, message: str, results: Sequence[tuple[int, PostedResult]]
    ) -> tuple[dict[str, Any], str]:
        """The turn's input, redacted, and the user's own text in it."""
        given = [results_message(results)] if results else []
        redacted = self._redactor.redact([*given, HumanMessage(message)])
        return {"messages": redacted}, redacted[-1].text

    def stream_retry(
        self, thread_id: str, *, user: int | None = None
    ) -> AsyncGenerator[StreamEvent, None]:
        """Like retry, as events."""
        return self._streamed(thread_id, None, user=user)

    async def stream_resume(
        self, thread_id: str, answers: Mapping[str, Any] | None = None, *, user: int | None = None
    ) -> AsyncGenerator[StreamEvent, None]:
        """Like resume, as events."""
        value = await self._resume_value(thread_id, answers)
        async with aclosing(self._streamed(thread_id, value, user=user)) as events:
            async for event in events:
                yield event

    async def _resume_value(
        self, thread_id: str, answers: Mapping[str, Any] | None = None
    ) -> Command[Any]:
        state = await self._agent.aget_state(self._config(thread_id))
        # The answers are kept with the conversation, so they are redacted like the messages (#46).
        given = await asyncio.to_thread(self._redactor.redact_value, dict(answers or {}))
        # A request without an answer, such as a skipped question, gets None.
        return Command(resume={pending.id: given.get(pending.id) for pending in state.interrupts})

    async def _streamed(
        self, thread_id: str, value: Any, message: str = "", user: int | None = None
    ) -> AsyncGenerator[StreamEvent, None]:
        # The events are made inside the run, so they pass through a queue to the caller.
        queue: asyncio.Queue[StreamEvent | None] = asyncio.Queue()

        async def run() -> None:
            try:
                ended = await self._run_with_events(thread_id, value, message, queue.put, user)
                await queue.put(ended)
            finally:
                await queue.put(None)

        task = asyncio.create_task(run())
        try:
            while (event := await queue.get()) is not None:
                yield event
            await task
        finally:
            # If the caller stopped listening, e.g. the browser closed the connection, stop the
            # turn and wait until it has stopped, so that the next turn starts after it.
            task.cancel()
            await asyncio.wait([task])

    async def _run_with_events(
        self,
        thread_id: str,
        value: Any,
        message: str,
        emit: Callable[[StreamEvent], Awaitable[None]],
        user: int | None = None,
    ) -> StreamEvent:
        """Run the turn, emitting its events, and return the END event."""
        try:
            reply = await self._run(thread_id, value, message, emit, user)
        except ModelFailureError as error:
            await emit(
                StreamEvent(EventKind.MODEL_FAILURE, failure=error.kind, reason=error.reason)
            )
            return StreamEvent(EventKind.END)
        if reply.activation_requests:
            requests = reply.activation_requests
            await emit(StreamEvent(EventKind.ACTIVATION_REQUEST, activation_requests=requests))
        return StreamEvent(
            EventKind.END,
            reports=reply.reports,
            stop_reason=reply.stop_reason,
            contradicts=bool(SafetyClaims.of(reply.reports).find(reply.text)),
        )

    async def _run(
        self,
        thread_id: str,
        value: Any,
        message: str = "",
        emit: Callable[[StreamEvent], Awaitable[None]] | None = None,
        user: int | None = None,
    ) -> Reply:
        config = self._config(thread_id)
        start = TaskStart(ModelTask.CHAT, thread_id, self._model, message)
        context = TaskContext(user=user)
        # The ids of the messages before the turn. None until they are read.
        seen: set[str | None] | None = None

        async def work() -> dict[str, Any]:
            nonlocal seen
            # Both read the database, so they are part of the task: when the database fails,
            # the posthooks still record how the turn ended (#88).
            seen = {m.id for m in await self._messages(config)}
            context.preferences = await asyncio.to_thread(self._settings, user)
            if emit is None:
                return await self._agent.ainvoke(value, config, context=context)
            return await self._stream(value, config, context, emit)

        async def finish(result: dict[str, Any] | None, error: Exception | None) -> TaskEnd:
            messages = await self._after_turn(config, seen)
            new = [m for m in messages if seen is not None and m.id not in seen]
            if self._records is not None and user is not None and seen is not None:
                await asyncio.to_thread(
                    self._records.record, thread_id, user, self._model, messages, seen, context
                )
            replies = [m for m in new if isinstance(m, AIMessage)]
            usage = [m.usage_metadata for m in replies if m.usage_metadata]
            model_failed = isinstance(error, ModelFailureError)
            if result is not None:
                interrupted = bool(result.get("__interrupt__"))
                outcome = TaskOutcome.ACTIVATION_REQUEST if interrupted else TaskOutcome.ANSWER
            else:
                outcome = TaskOutcome.FAILED
            return TaskEnd(
                start,
                outcome,
                tools=tuple(call["name"] for m in replies for call in m.tool_calls),
                reports=tuple(context.reports),
                # The context counts the calls outside the conversation: hooks and summaries.
                input_tokens=sum(u["input_tokens"] for u in usage) + context.input_tokens,
                output_tokens=sum(u["output_tokens"] for u in usage) + context.output_tokens,
                failure=error.kind if isinstance(error, ModelFailureError) else None,
                error=type(error).__name__ if error and not model_failed else "",
                answer=replies[-1].text if outcome is TaskOutcome.ANSWER and replies else "",
            )

        task = CURRENT_TASK.set(context)
        try:
            end, result = await self._runner.run(start, work, finish)
        finally:
            CURRENT_TASK.reset(task)
        if result is None:
            return Reply(stop_reason=end.stop_reason)
        if interrupts := result.get("__interrupt__"):
            # The id lets the screen tell the requests apart and answer each one.
            pending = [{"id": request.id, **request.value} for request in interrupts]
            requests = _in_call_order(pending, result["messages"])
            return Reply(activation_requests=requests, reports=end.reports)
        return Reply(result["messages"][-1].text, reports=end.reports)

    async def _stream(
        self,
        value: Any,
        config: RunnableConfig,
        context: TaskContext,
        emit: Callable[[StreamEvent], Awaitable[None]],
    ) -> dict[str, Any]:
        """Run the turn and emit its events. Returns what ainvoke would have returned."""
        interrupts: list[Any] = []
        async for mode, chunk in self._agent.astream(
            value, config, context=context, stream_mode=["messages", "updates"]
        ):
            if mode == "messages":
                piece, metadata = chunk
                # Only the answer: a summary (#51) is written in another node.
                answer = metadata.get("langgraph_node") == "model"
                if answer and isinstance(piece, AIMessageChunk):
                    if thought := _thought(piece):
                        await emit(StreamEvent(EventKind.THINKING, text=thought))
                    if piece.text:
                        await emit(StreamEvent(EventKind.TEXT, text=piece.text))
                continue
            for node, update in chunk.items():
                if node == "__interrupt__":
                    interrupts.extend(update)
                    continue
                for done in update.get("messages", []) if isinstance(update, dict) else []:
                    if node == "model" and isinstance(done, AIMessage):
                        for call in done.tool_calls:
                            await emit(StreamEvent(EventKind.TOOL_START, tool=call["name"]))
                    elif node == "tools" and isinstance(done, ToolMessage):
                        await emit(
                            StreamEvent(
                                EventKind.TOOL_END,
                                tool=done.name or "",
                                outcome=ToolOutcome.of(done),
                            )
                        )
        return {"messages": await self._messages(config), "__interrupt__": tuple(interrupts)}

    def _settings(self, user: int | None) -> dict[str, str]:
        """The saved answer settings of the user of the turn, read once per turn (#47)."""
        if self._preferences is None or user is None:
            return {}
        return self._preferences.get(user)

    async def _messages(self, config: RunnableConfig) -> list[AnyMessage]:
        state = await self._agent.aget_state(config)
        return list(state.values.get("messages", []))

    async def _after_turn(
        self, config: RunnableConfig, seen: set[str | None] | None
    ) -> list[AnyMessage]:
        """The messages of the conversation after the turn, for its record.

        Empty if the turn stopped before the conversation was read, or if it cannot be read now:
        the end of the turn is still recorded, without its messages, tools and tokens.
        """
        if seen is None:
            return []
        try:
            return await self._messages(config)
        except DatabaseError:
            return []

    @staticmethod
    def _config(thread_id: str) -> RunnableConfig:
        return {"configurable": {"thread_id": thread_id}}


def _thought(piece: AIMessageChunk) -> str:
    """The summary of its thinking in a piece of a message, in LangChain's one form for all."""
    if isinstance(piece.content, str):
        return ""
    blocks = (b for b in piece.content_blocks if b["type"] == "reasoning")
    return "".join(b.get("reasoning") or "" for b in blocks)


def _in_call_order(
    requests: list[dict[str, Any]], messages: list[AnyMessage]
) -> tuple[dict[str, Any], ...]:
    """Requests in the order the model asked for them. Activation and root requests are matched to
    their tool calls; others go last.

    Tool calls run at the same time, so the requests can come in any order.
    """
    asked = next(m for m in reversed(messages) if isinstance(m, AIMessage) and m.tool_calls)
    calls = [_asked_for(call) for call in asked.tool_calls]

    def position(request: dict[str, Any]) -> int:
        match request.get("type"):
            case "root":
                key: tuple[Any, ...] = ("scan_server", request.get("server"))
            case "activation":
                key = ("request_activation", request.get("check"), request.get("version"))
            case _:
                return len(calls)
        return calls.index(key) if key in calls else len(calls)

    return tuple(sorted(requests, key=position))


def _asked_for(call: ToolCall) -> tuple[Any, ...]:
    """What a tool call may ask the user about: a server to read as root, or a check to activate."""
    args = call["args"]
    if call["name"] == "scan_server":
        return (call["name"], args.get("server"))
    return (call["name"], args.get("name"), args.get("version"))
