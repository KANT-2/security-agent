from pydantic import Field

from agent.web.model_choice import ModelChoice


class ResumeRequest(ModelChoice):
    """Continue a conversation, with the answers to its pending questions by request id.

    Activation requests need no answer: the administrator decides through the check routes, and
    an answer given for one is ignored (SRV-04).
    """

    answers: dict[str, list[str]] = Field(default_factory=dict)
