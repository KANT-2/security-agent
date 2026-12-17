from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from agent.assistant.model_call_outcome import ModelCallOutcome
from agent.models import ModelTask


@dataclass(frozen=True)
class ModelCallRecord:
    """The usage of one model call, without its body (#69, #45).

    A call outside a conversation has no `conversation_id`; one that wrote no stored message, such
    as a summary, has no `message_id`. `langsmith_run_id` follows the call in LangSmith, which
    keeps no bodies either (SEC-05). `effort` is the level sent, as the model's LangChain profile
    names it: the user may pick one that ReasoningEffort does not list, such as xhigh (MDL-01).
    """

    at: datetime
    task: ModelTask
    provider: str
    model: str
    input_tokens: int
    output_tokens: int
    duration_ms: int
    outcome: ModelCallOutcome
    effort: str | None = None
    conversation_id: int | None = None
    message_id: int | None = None
    message_at: datetime | None = None
    langsmith_run_id: UUID | None = None
