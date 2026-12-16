from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class TranscriptPart:
    """Text the model wrote, or the name of a tool it ran. Tool inputs and outputs are left out."""

    kind: Literal["text", "tool"]
    text: str = ""
    tool: str = ""
