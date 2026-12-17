from enum import StrEnum
from typing import Any, Self

from langchain_core.messages import ToolMessage

# What the model reads when a tool ran and found nothing. OpenAI takes no status with a tool's
# result and reads an empty one as no answer at all, so the words say it was not a failure.
EMPTY_RESULT = "The tool ran and found nothing: its result is empty. This is not an error."


class ToolOutcome(StrEnum):
    """How a tool call ended: with a result, with an empty result, or failed.

    The screen shows it beside the tool's name. A failure is a ToolMessage with status "error",
    such as a rejected request or an error nobody expected.
    """

    DONE = "done"
    EMPTY = "empty"
    FAILED = "failed"

    @classmethod
    def of(cls, message: ToolMessage) -> Self:
        """The outcome of a tool's result, as the conversation keeps it.

        An empty result counts whether it was replaced with EMPTY_RESULT or, in a conversation
        kept before that, left as it was.
        """
        if message.status == "error":
            return cls.FAILED
        if message.content == EMPTY_RESULT or is_empty(message.content):
            return cls.EMPTY
        return cls.DONE


def is_empty(content: Any) -> bool:
    """Whether a tool's result holds nothing: no text, an empty list or an empty JSON value."""
    if isinstance(content, str):
        return content.strip() in ("", "[]", "{}", "null")
    return isinstance(content, list) and not content
