from enum import StrEnum


class ReasoningEffort(StrEnum):
    """How much the model reasons before answering.

    Only the levels that Anthropic, OpenAI and Google all accept. Each provider also has others
    (minimal, xhigh, max) that the rest do not.
    """

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
