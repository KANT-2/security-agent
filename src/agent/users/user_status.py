from enum import StrEnum


class UserStatus(StrEnum):
    """Only APPROVED users may sign in. A user is never deleted: DISABLED takes its place."""

    PENDING = "pending"
    APPROVED = "approved"
    DISABLED = "disabled"
