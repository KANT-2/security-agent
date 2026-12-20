from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from time import monotonic
from typing import Any

from langchain.agents.middleware import AgentMiddleware, ModelRequest, ModelResponse
from langchain.agents.structured_output import StructuredOutputError
from langchain_core.messages import AIMessage, ToolMessage
from langgraph.errors import GraphBubbleUp
from langgraph.prebuilt.tool_node import ToolCallRequest
from langgraph.types import Command

from agent.assistant.model_call_outcome import ModelCallOutcome
from agent.assistant.model_call_timing import ModelCallTiming
from agent.assistant.model_errors import arguments_not_an_object
from agent.assistant.refusal import refusal_reason
from agent.assistant.task_context import CURRENT_TASK
from agent.assistant.tool_call_timing import ToolCallTiming
from agent.models import ModelTask


class CallTimingMiddleware(AgentMiddleware):
    """Measures each model and tool call of a turn into the running task, to store it (#69).

    It only watches: every call passes through unchanged. In a conversation it sits outside
    ModelFailureMiddleware, so a refusal it raises is measured, and inside ToolResultMiddleware,
    so a tool's error is seen before it becomes the text the model reads. A tool that stops to
    ask the user is not measured: it runs again from the start when the turn resumes.

    TaskAgent puts it inside ModelFailureMiddleware instead, next to the model, so a refusal is
    measured with the tokens of its reply before the failure check drops it (#124 (c)). There it
    sees the provider's reply and errors as they are. A reply that does not fit the answer of the
    task, such as structured output of another shape or tool arguments that are not an object,
    was still answered by the provider: it is an ANSWER here, and the task says it was invalid.
    `task` names what the calls are for: CHAT in a conversation, the task of a TaskAgent run.
    """

    def __init__(self, effort: str | None = None, *, task: ModelTask = ModelTask.CHAT) -> None:
        super().__init__()
        self._effort = effort
        self._task = task

    async def awrap_model_call(
        self,
        request: ModelRequest[Any],
        handler: Callable[[ModelRequest[Any]], Awaitable[ModelResponse[Any]]],
    ) -> ModelResponse[Any]:
        at, started = datetime.now(UTC), monotonic()
        try:
            response = await handler(request)
        except StructuredOutputError as error:
            # The provider answered, in a shape the answer of the task does not take.
            self._model_call(at, started, ModelCallOutcome.ANSWER, error.ai_message)
            raise
        except Exception as error:
            answered = arguments_not_an_object(error) is not None
            outcome = ModelCallOutcome.ANSWER if answered else ModelCallOutcome.of(error)
            self._model_call(at, started, outcome)
            raise
        replies = [m for m in response.result if isinstance(m, AIMessage)]
        reply = replies[-1] if replies else None
        # Only seen next to the model: in a conversation the failure check raised it already.
        try:
            refused = reply is not None and refusal_reason(reply) is not None
        except Exception:  # noqa: BLE001 - the failure check tells; this only measures.
            refused = False
        outcome = ModelCallOutcome.REFUSAL if refused else ModelCallOutcome.ANSWER
        self._model_call(at, started, outcome, reply)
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
                self._task,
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
