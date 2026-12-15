from collections.abc import Awaitable, Callable
from typing import Any, TypeVar

from langchain.agents.middleware import AgentMiddleware, ModelRequest, ModelResponse
from langchain_core.messages import AIMessage

from agent.assistant.failure_kind import FailureKind
from agent.assistant.model_failure_error import ModelFailureError
from agent.assistant.refusal import refusal_reason

T = TypeVar("T")


class ModelFailureMiddleware(AgentMiddleware):
    """Stops the turn when the model refuses or fails. Never switches models itself (MDL-04)."""

    async def awrap_model_call(
        self,
        request: ModelRequest[Any],
        handler: Callable[[ModelRequest[Any]], Awaitable[ModelResponse[Any]]],
    ) -> ModelResponse[Any]:
        response = await checked(handler(request))
        for message in response.result:
            if isinstance(message, AIMessage):
                # Raising keeps the refusal out of the history, so another model can answer.
                raise_if_refused(message)
        return response


async def checked(call: Awaitable[T]) -> T:
    """Await a model call, and raise ModelFailureError if it fails or refuses (MDL-04)."""
    try:
        result = await call
    except Exception as error:
        reason = f"{type(error).__name__}: {error}"
        raise ModelFailureError(FailureKind.ERROR, reason) from error
    if isinstance(result, AIMessage):
        raise_if_refused(result)
    return result


def raise_if_refused(message: AIMessage) -> None:
    refusal = refusal_reason(message)
    if refusal is not None:
        raise ModelFailureError(FailureKind.REFUSAL, refusal)
