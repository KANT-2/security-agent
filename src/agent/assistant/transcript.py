from dataclasses import dataclass
from typing import Any

from agent.assistant.transcript_entry import TranscriptEntry


@dataclass(frozen=True)
class Transcript:
    """A past conversation as the screen shows it, with the requests still waiting for the user.

    The requests have the shape of `Reply.activation_requests`. `work_server` is the server of a
    remediation conversation (REM-01).
    """

    thread_id: str
    title: str
    entries: tuple[TranscriptEntry, ...]
    requests: tuple[dict[str, Any], ...] = ()
    work_server: str | None = None
