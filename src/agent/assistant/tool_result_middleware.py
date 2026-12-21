import json
import logging
from collections.abc import Awaitable, Callable
from typing import Any

from langchain.agents.middleware import AgentMiddleware
from langchain_core.messages import ToolMessage
from langgraph.errors import GraphBubbleUp
from langgraph.prebuilt.tool_node import ToolCallRequest
from langgraph.types import Command

from agent.assistant.tool_outcome import EMPTY_RESULT, is_empty
from agent.assistant.visible_text import visible_text

logger = logging.getLogger(__name__)


class ToolResultMiddleware(AgentMiddleware):
    """Gives the model tool results it can tell apart: a result, an empty one, or a failure.

    OpenAI takes no status with a tool's result, and an empty list reached GPT as `{}`, which it
    read as a tool that does not answer. So the text itself says which it is:

    - An empty result becomes EMPTY_RESULT.
    - A list of strings becomes JSON text, as Chat Completions takes only text parts.
    - A failure keeps status "error" and says it failed. A rejection, raised by a tool as a
      ToolException, keeps its reason. An error nobody expected gives only its type, as its
      message can hold addresses or connection details (SEC-04), and the turn goes on, so the
      model can tell the user instead of the conversation ending with a call left unanswered.

    A question to the user (an interrupt) passes through.

    The characters a person cannot see are replaced in the text of every result, as a result can
    carry text from a server or a vulnerability database (SEC-06, #171).
    """

    async def awrap_tool_call(
        self,
        request: ToolCallRequest,
        handler: Callable[[ToolCallRequest], Awaitable[ToolMessage | Command[Any]]],
    ) -> ToolMessage | Command[Any]:
        name = request.tool_call["name"]
        try:
            result = await handler(request)
        except GraphBubbleUp:
            raise
        except Exception as error:  # noqa: BLE001 - the model is told, and the turn goes on.
            kind = type(error).__name__
            logger.warning("The tool %s failed (%s)", name, kind)
            return ToolMessage(
                f"Failed: the tool stopped with an error ({kind}). Its result is unknown.",
                tool_call_id=request.tool_call["id"],
                name=name,
                status="error",
            )
        if not isinstance(result, ToolMessage):
            return result
        if is_empty(result.content):
            if result.status == "error":
                return result.model_copy(update={"content": "Failed: the tool gave no reason."})
            return result.model_copy(update={"content": EMPTY_RESULT})
        if isinstance(result.content, list) and all(isinstance(i, str) for i in result.content):
            text = json.dumps([visible_text(i) for i in result.content], ensure_ascii=False)
            return result.model_copy(update={"content": text})
        return result.model_copy(update={"content": _visible(result.content)})


def _visible(content: Any) -> Any:
    """The content of a result with hidden characters replaced in its text, the rest unchanged."""
    if isinstance(content, str):
        return visible_text(content)
    if isinstance(content, list):
        return [_visible(item) for item in content]
    if isinstance(content, dict) and isinstance(content.get("text"), str):
        return {**content, "text": visible_text(content["text"])}
    return content
