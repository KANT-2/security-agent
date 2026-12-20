from datetime import datetime

from pydantic import BaseModel

from agent.assistant import AttemptKind, Triage


class AttemptSummary(BaseModel):
    """One attempt to classify a vulnerability, for administrators to read (#66).

    `reason`, `returned_text` and `refusal_reason` were written by a model or a provider: text
    from outside, shown apart from what code made and never as HTML (SEC-06). `current` tells
    whether it was for the question as it is now.
    """

    at: datetime
    fingerprint: str
    current: bool
    kind: AttemptKind
    triage: Triage | None = None
    reason: str | None = None
    returned_text: str | None = None
    refusal_reason: str | None = None
    error_type: str | None = None
    caused_by_request: bool = False
