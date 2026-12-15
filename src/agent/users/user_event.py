from dataclasses import dataclass
from datetime import datetime

from agent.users.role import Role
from agent.users.user_action import UserAction


@dataclass(frozen=True)
class UserEvent:
    """One change to a user. `actor_id` is None when nobody signed in did it, as on sign-up."""

    user_id: int
    action: UserAction
    at: datetime
    actor_id: int | None = None
    role: Role | None = None
