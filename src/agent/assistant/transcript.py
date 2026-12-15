from dataclasses import dataclass
from typing import Any

from agent.assistant.transcript_entry import TranscriptEntry


@dataclass(frozen=True)
class Transcript:
    """A past conversation as the screen shows it, with the requests still waiting for the user.

    The requests have the shape of `Reply.requests`.
    """

    thread_id: str
    title: str
    entries: tuple[TranscriptEntry, ...]
    requests: tuple[dict[str, Any], ...] = ()
