from collections.abc import Awaitable, Callable
from typing import Any

from langchain.agents.middleware import AgentMiddleware, ModelRequest, ModelResponse

from agent.assistant.redactor import Redactor


class RedactionMiddleware(AgentMiddleware):
    """Redacts everything sent to the model, including the user's own messages and the prompt."""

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
