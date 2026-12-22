from typing import Any

from langchain.agents.middleware import AgentMiddleware, AgentState
from langgraph.runtime import Runtime

from agent.assistant.failure_kind import FailureKind
from agent.assistant.model_failure_error import ModelFailureError

# The most model calls of one turn. An answer that uses tools takes a few; a model that keeps
# calling them, by mistake or because a text from a server told it to, stops here (SEC-06).
MOST_CALLS = 40


class ModelCallsMiddleware(AgentMiddleware):
    """Stops a turn of a conversation before the model is called more than `most` times.

    Every call may scan servers and costs the user's tokens. The conversation is kept: a new
    message, trying again, or settling a request starts a new count, as a person did that.
    """

    def __init__(self, most: int = MOST_CALLS) -> None:
        super().__init__()
        self._most = most

    async def abefore_model(self, state: AgentState, runtime: Runtime[Any]) -> None:
        if runtime.context.calls >= self._most:
            reason = f"The model was called {self._most} times without finishing its answer"
            raise ModelFailureError(FailureKind.LIMIT, reason)
        runtime.context.calls += 1
