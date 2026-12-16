from collections.abc import Awaitable, Callable
from typing import Any

from langchain.agents.middleware import AgentMiddleware, ModelRequest, ModelResponse


class ReasoningEffortMiddleware(AgentMiddleware):
    """Adds the reasoning effort settings to every model call.

    LangChain calls `request.model.bind(**request.model_settings)`, so only the settings change.
    The model stays the one the user chose (MDL-01, MDL-04).
    """

    def __init__(self, settings: dict[str, Any]) -> None:
        super().__init__()
        self.settings = settings

    async def awrap_model_call(
        self,
        request: ModelRequest[Any],
        handler: Callable[[ModelRequest[Any]], Awaitable[ModelResponse[Any]]],
    ) -> ModelResponse[Any]:
        settings = {**request.model_settings, **self.settings}
        return await handler(request.override(model_settings=settings))
