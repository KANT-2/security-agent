from dataclasses import dataclass
from typing import Literal

from agent.assistant.tool_outcome import ToolOutcome


@dataclass(frozen=True)
class TranscriptPart:
    """Text the model wrote, or the name of a tool it ran. Tool inputs and outputs are left out.

    A tool's `outcome` says whether it gave a result, an empty one or failed. It is None for a
    tool that has no result yet, such as one waiting for the user's answer.
    """

    kind: Literal["text", "tool"]
    text: str = ""
    tool: str = ""
    outcome: ToolOutcome | None = None
