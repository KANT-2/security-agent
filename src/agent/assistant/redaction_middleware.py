from collections.abc import Awaitable, Callable
from dataclasses import replace
from typing import Any

from langchain.agents.middleware import AgentMiddleware, ModelRequest, ModelResponse
from langchain_core.messages import BaseMessage, ToolMessage
from langgraph.prebuilt.tool_node import ToolCallRequest
from langgraph.types import Command

from agent.assistant.redactor import Redactor


class RedactionMiddleware(AgentMiddleware):
    """Redacts everything sent to the model, including the user's own messages and the prompt.

    Tool results are redacted before they enter the conversation too, so the stored conversation
    holds no more than the model saw (#46). So is what a Command a tool returns writes to the
    state. The user's message and answers are redacted by the assistant before it starts the turn.
    """

    def __init__(self, redactor: Redactor) -> None:
        super().__init__()
        self.redactor = redactor

    async def awrap_model_call(
        self,
        request: ModelRequest[Any],
        handler: Callable[[ModelRequest[Any]], Awaitable[ModelResponse[Any]]],
    ) -> ModelResponse[Any]:
        overrides: dict[str, Any] = {"messages": self.redactor.redact(request.messages)}
        if request.system_message is not None:
            [overrides["system_message"]] = self.redactor.redact([request.system_message])
        return await handler(request.override(**overrides))

    async def awrap_tool_call(
        self,
        request: ToolCallRequest,
        handler: Callable[[ToolCallRequest], Awaitable[ToolMessage | Command[Any]]],
    ) -> ToolMessage | Command[Any]:
        result = await handler(request)
        if isinstance(result, ToolMessage):
            [redacted] = self.redactor.redact([result])
            return redacted
        if isinstance(result.update, dict):
            update = {key: self._redacted(value) for key, value in result.update.items()}
            return replace(result, update=update)
        return result

    def _redacted(self, value: Any) -> Any:
        """A value a Command writes to the state: messages, lists of them, or plain values."""
        if isinstance(value, BaseMessage):
            [redacted] = self.redactor.redact([value])
            return redacted
        if isinstance(value, list):
            return [self._redacted(item) for item in value]
        return self.redactor.redact_value(value)
