from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from time import monotonic
from typing import Any

from langchain.agents.middleware import AgentMiddleware, ModelRequest, ModelResponse
from langchain_core.messages import AIMessage, ToolMessage
from langgraph.errors import GraphBubbleUp
from langgraph.prebuilt.tool_node import ToolCallRequest
from langgraph.types import Command

from agent.assistant.model_call_outcome import ModelCallOutcome
from agent.assistant.model_call_timing import ModelCallTiming
from agent.assistant.task_context import CURRENT_TASK
from agent.assistant.tool_call_timing import ToolCallTiming
from agent.models import ModelTask, ReasoningEffort


class CallTimingMiddleware(AgentMiddleware):
    """Measures each model and tool call of a turn into the running task, to store it (#69).

    It only watches: every call passes through unchanged. It sits outside ModelFailureMiddleware,
    so a refusal it raises is measured, and inside ToolResultMiddleware, so a tool's error is seen
    before it becomes the text the model reads. A tool that stops to ask the user is not measured:
    it runs again from the start when the turn resumes.
    """

    def __init__(self, effort: ReasoningEffort | None = None) -> None:
        super().__init__()
        self._effort = effort

    async def awrap_model_call(
        self,
        request: ModelRequest[Any],
        handler: Callable[[ModelRequest[Any]], Awaitable[ModelResponse[Any]]],
    ) -> ModelResponse[Any]:
        at, started = datetime.now(UTC), monotonic()
        try:
            response = await handler(request)
        except Exception as error:
            self._model_call(at, started, ModelCallOutcome.of(error))
            raise
        replies = [m for m in response.result if isinstance(m, AIMessage)]
        self._model_call(at, started, ModelCallOutcome.ANSWER, replies[-1] if replies else None)
        return response

    async def awrap_tool_call(
        self,
        request: ToolCallRequest,
        handler: Callable[[ToolCallRequest], Awaitable[ToolMessage | Command[Any]]],
    ) -> ToolMessage | Command[Any]:
        started_at = datetime.now(UTC)
        try:
            result = await handler(request)
        except GraphBubbleUp:
            raise
        except Exception as error:
            _tool_call(request, started_at, type(error).__name__)
            raise
        _tool_call(request, started_at)
        return result

    def _model_call(
        self,
        at: datetime,
        started: float,
        outcome: ModelCallOutcome,
        reply: AIMessage | None = None,
    ) -> None:
        if (task := CURRENT_TASK.get()) is None:
            return
        usage = (reply.usage_metadata if reply is not None else None) or {}
        task.model_calls.append(
            ModelCallTiming(
                at,
                ModelTask.CHAT,
                round((monotonic() - started) * 1000),
                outcome,
                usage.get("input_tokens", 0),
                usage.get("output_tokens", 0),
                self._effort,
                reply.id if reply is not None else None,
            )
        )


def _tool_call(request: ToolCallRequest, started_at: datetime, error_kind: str = "") -> None:
    if (task := CURRENT_TASK.get()) is None or not (call_id := request.tool_call.get("id")):
        return
    task.tool_calls[call_id] = ToolCallTiming(started_at, datetime.now(UTC), error_kind)
