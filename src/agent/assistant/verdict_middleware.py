from collections.abc import Awaitable, Callable
from typing import Any

from langchain.agents.middleware import AgentMiddleware
from langchain_core.messages import ToolMessage
from langgraph.prebuilt.tool_node import ToolCallRequest
from langgraph.types import Command
from pydantic import TypeAdapter

from agent.assistant.task_context import TaskContext
from agent.results import ServerReport

# A report kept beside the text of a tool's result, as plain JSON values.
REPORT = TypeAdapter(ServerReport)


class VerdictMiddleware(AgentMiddleware):
    """Takes the verdicts off tool results and keeps them in the TaskContext of the run.

    The model sees only the text of a report. The reply carries the objects, so the verdicts shown
    are the ones code made, whatever the model says about them (AGT-03). The tool's message keeps
    the report as JSON values in its artifact, which no model is sent, so a past conversation
    shows the same verdicts (ConversationHistory.transcript). No objects enter the checkpoint.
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
        return result.model_copy(
            update={"artifact": REPORT.dump_python(result.artifact, mode="json")}
        )
