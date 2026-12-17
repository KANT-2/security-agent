from enum import StrEnum


class AttemptKind(StrEnum):
    """How one attempt to classify a vulnerability ended (#66).

    It is separate from FailureKind, which the chat shows, because only classification has
    answers outside a fixed format. REFUSAL comes from refusal_reason, the chat's check (#89),
    or, if it misses one, from the answer parser. ERROR is any exception during the call.
    """

    # One of the three answers (Triage).
    ANSWER = "answer"
    # A reply that is not one of the three answers: plain text, another value or another tool.
    INVALID = "invalid"
    REFUSAL = "refusal"
    # The call failed, for example on the connection, the key or a rate limit.
    ERROR = "error"
