from collections.abc import Awaitable, Callable
from typing import Any

from langchain.agents.middleware import AgentMiddleware, ModelRequest, ModelResponse
from langchain_core.messages import AnyMessage, HumanMessage, SystemMessage

from agent.assistant.prompt_builder import PromptBuilder

# What SummarizationMiddleware puts before a summary, and the mark it leaves on the message.
SUMMARY_START = "Here is a summary of the conversation to date:\n\n"
SUMMARY_SOURCE = "summarization"
# Left in place of the summary, so the messages still start with the user (some providers need it).
SUMMARY_MOVED = "The earlier conversation is summarized in the system prompt."


class SystemPromptMiddleware(AgentMiddleware):
    """Builds the system prompt for every model call, so its sections can change between calls.

    A summary of a compacted conversation (#51) arrives as a user message. It is moved into the
    <summary> section, so the model reads it as data and not as the user's words (SEC-06). The
    conversation state keeps it as it is.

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
        prompt = SystemMessage(self.builder.build(summary=summary))
        return await handler(request.override(system_message=prompt, messages=messages))


def _take_summary(messages: list[AnyMessage]) -> tuple[str, list[AnyMessage]]:
    summary, kept = "", []
    for message in messages:
        if message.additional_kwargs.get("lc_source") == SUMMARY_SOURCE:
            summary = message.text.removeprefix(SUMMARY_START)
            message = HumanMessage(SUMMARY_MOVED, id=message.id)
        kept.append(message)
    return summary, kept
