from dataclasses import dataclass
from datetime import datetime

from agent.users.role import Role
from agent.users.user_status import UserStatus


@dataclass(frozen=True)
class User:
    """Someone who uses the web page. `approved_by` is None for the first administrator."""

    id: int
    login: str
    role: Role
    status: UserStatus
    created_at: datetime
    approved_by: int | None = None
    approved_at: datetime | None = None

    @property
    def is_admin(self) -> bool:
        """Whether the user may approve users and make administrator decisions now."""
        return self.role is Role.ADMIN and self.status is UserStatus.APPROVED
