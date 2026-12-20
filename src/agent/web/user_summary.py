from datetime import datetime

from pydantic import BaseModel

from agent.users import Role, User, UserStatus


class UserSummary(BaseModel):
    """A user on the users page (WEB-01). `can_sign_in` is whether they have set a password and
    an authenticator app: one who has not needs a setup code.
    """

    id: int
    login: str
    role: Role
    status: UserStatus
    created_at: datetime
    approved_at: datetime | None
    can_sign_in: bool

    @classmethod
    def of(cls, user: User, can_sign_in: bool) -> "UserSummary":
        return cls(
            id=user.id,
            login=user.login,
            role=user.role,
            status=user.status,
            created_at=user.created_at,
            approved_at=user.approved_at,
            can_sign_in=can_sign_in,
        )
