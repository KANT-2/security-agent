from dataclasses import dataclass
from typing import Literal

from agent.assistant.transcript_part import TranscriptPart


@dataclass(frozen=True)
class TranscriptEntry:
    """One message of the user, or one answer of the agent with the tools it ran in order."""

    role: Literal["user", "agent"]
    parts: tuple[TranscriptPart, ...]
