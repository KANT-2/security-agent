from collections.abc import Awaitable, Callable
from typing import Any

from langchain.agents.middleware import AgentMiddleware, ModelRequest, ModelResponse
from langchain_core.messages import SystemMessage

from agent.assistant.prompt_builder import PromptBuilder


class SystemPromptMiddleware(AgentMiddleware):
    """Builds the system prompt for every model call, so its sections can change between calls.

    It goes before RedactionMiddleware, which then redacts the prompt with the messages (SEC-04).
    """

    def __init__(self, builder: PromptBuilder) -> None:
        super().__init__()
        self.builder = builder

    async def awrap_model_call(
        self,
        request: ModelRequest[Any],
        handler: Callable[[ModelRequest[Any]], Awaitable[ModelResponse[Any]]],
    ) -> ModelResponse[Any]:
        prompt = SystemMessage(self.builder.build())
        return await handler(request.override(system_message=prompt))
