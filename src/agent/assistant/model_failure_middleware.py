from collections.abc import Awaitable, Callable
from typing import Any

from langchain.agents.middleware import AgentMiddleware, ModelRequest, ModelResponse
from langchain_core.messages import AIMessage

from agent.assistant.failure_kind import FailureKind
from agent.assistant.model_failure_error import ModelFailureError
from agent.assistant.refusal import refusal_reason


class ModelFailureMiddleware(AgentMiddleware):
    """Stops the turn when the model refuses or fails. Never switches models itself (MDL-04)."""

    async def awrap_model_call(
        self,
        request: ModelRequest[Any],
        handler: Callable[[ModelRequest[Any]], Awaitable[ModelResponse[Any]]],
    ) -> ModelResponse[Any]:
        try:
            response = await handler(request)
        except Exception as error:
            reason = f"{type(error).__name__}: {error}"
            raise ModelFailureError(FailureKind.ERROR, reason) from error
        for message in response.result:
            refusal = refusal_reason(message) if isinstance(message, AIMessage) else None
            if refusal is not None:
                # Raising keeps the refusal out of the history, so another model can answer.
                raise ModelFailureError(FailureKind.REFUSAL, refusal)
        return response
