from enum import StrEnum


class MessageRole(StrEnum):
    """Who wrote a stored message (#69)."""

    USER = "user"
    ASSISTANT = "assistant"
    # Left in a conversation by a scheduled job, such as a scan result (WEB-02).
    RESULT = "result"
