from collections.abc import Awaitable, Callable
from typing import Any

from langchain.agents.middleware import AgentMiddleware
from langchain_core.messages import ToolMessage
from langgraph.prebuilt.tool_node import ToolCallRequest
from langgraph.types import Command

from agent.assistant.task_context import TaskContext
from agent.results import ServerReport


class VerdictMiddleware(AgentMiddleware):
    """Takes the verdicts off tool results and keeps them in the TaskContext of the run.

    The model sees only the text of a report. The objects stay out of the conversation state, so
    they are not written to the checkpoint either. The reply carries them, so the verdicts shown
    are the ones code made, whatever the model says about them (AGT-03).
    """

    async def awrap_tool_call(
        self,
        request: ToolCallRequest,
        handler: Callable[[ToolCallRequest], Awaitable[ToolMessage | Command[Any]]],
    ) -> ToolMessage | Command[Any]:
        result = await handler(request)
        if not (isinstance(result, ToolMessage) and isinstance(result.artifact, ServerReport)):
            return result
        if isinstance(request.runtime.context, TaskContext):
            request.runtime.context.reports.append(result.artifact)
        return result.model_copy(update={"artifact": None})
