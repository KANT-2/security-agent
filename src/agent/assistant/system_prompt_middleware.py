from collections.abc import Awaitable, Callable
from typing import Any

from langchain.agents.middleware import AgentMiddleware, ModelRequest, ModelResponse
from langchain_core.messages import AnyMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.tools import BaseTool

from agent.assistant.prompt_builder import PromptBuilder
from agent.assistant.system_prompt import GUIDE_TOOL
from agent.assistant.task_context import TaskContext
from agent.assistant.tools import has_tool_result_in_user_turn

# What SummarizationMiddleware puts before a summary, and the mark it leaves on the message.
SUMMARY_START = "Here is a summary of the conversation to date:\n\n"
SUMMARY_SOURCE = "summarization"
# Left in place of the summary, so the messages still start with the user (some providers need it).
SUMMARY_MOVED = "The earlier conversation is summarized in the system prompt."
GUIDE_ANSWER_RULE = (
    "Use the product guide returned in this turn to answer the user's question in their language. "
    "Explain the relevant steps and preserve the screen labels. Say when a requested feature "
    "or step is not documented."
)


class SystemPromptMiddleware(AgentMiddleware):
    """Builds the system prompt for every model call, so its sections can change between calls.

    A summary of a compacted conversation (#51) arrives as a user message. It is moved into the
    <summary> section, so the model reads it as data and not as the user's words (SEC-06). The
    conversation state keeps it as it is. The user's saved answer settings (#47) go into the
    <memory> section, from the TaskContext of the run.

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
        summary, messages = _take_summary(request.messages)
        context = request.runtime.context if request.runtime is not None else None
        memory = context.preferences if isinstance(context, TaskContext) else None
        hide_preference = (
            not isinstance(context, TaskContext)
            or context.user is None
            or has_tool_result_in_user_turn(request.messages)
        )
        tools = request.tools
        if hide_preference:
            tools = [
                tool
                for tool in tools
                if not isinstance(tool, BaseTool) or tool.name != "remember_preference"
            ]
        prompt = self.builder.build(
            memory=memory,
            summary=summary,
            hidden_tool="remember_preference" if hide_preference else None,
        )
        for message in reversed(request.messages):
            if isinstance(message, HumanMessage):
                break
            if (
                isinstance(message, ToolMessage)
                and message.name == GUIDE_TOOL
                and message.status == "success"
            ):
                prompt = f"{prompt}\n{GUIDE_ANSWER_RULE}"
                break
        return await handler(
            request.override(system_message=SystemMessage(prompt), messages=messages, tools=tools)
        )


def _take_summary(messages: list[AnyMessage]) -> tuple[str, list[AnyMessage]]:
    summary, kept = "", []
    for message in messages:
        if message.additional_kwargs.get("lc_source") == SUMMARY_SOURCE:
            summary = message.text.removeprefix(SUMMARY_START)
            message = HumanMessage(SUMMARY_MOVED, id=message.id)
        kept.append(message)
    return summary, kept
