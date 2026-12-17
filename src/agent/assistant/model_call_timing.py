from dataclasses import dataclass
from datetime import datetime

from agent.assistant.model_call_outcome import ModelCallOutcome
from agent.models import ModelTask


@dataclass(frozen=True)
class ModelCallTiming:
    """One model call of a turn, measured while it ran, before it is stored (#69).

    `reply_id` is the id of the message the call wrote into the conversation, so the stored call
    can point at the stored message. Calls that wrote none, such as a summary, a hook's call or a
    failure, have no `reply_id`. `effort` is the level sent, as the model's profile names it.
    """

    at: datetime
    task: ModelTask
    duration_ms: int
    outcome: ModelCallOutcome
    input_tokens: int = 0
    output_tokens: int = 0
    effort: str | None = None
    reply_id: str | None = None
