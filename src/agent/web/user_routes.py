from typing import Annotated

from fastapi import APIRouter, Depends

from agent.application import Application
from agent.users import SETUP_CODE_LIFETIME, User
from agent.web.page_access import PageAccess
from agent.web.page_error import PageError
from agent.web.role_choice import RoleChoice
from agent.web.setup_code_info import SetupCodeInfo
from agent.web.user_summary import UserSummary

NO_ADMIN = "There is no administrator yet. Make one with: vuln-agent user create-admin LOGIN"


def user_router(application: Application, access: PageAccess) -> APIRouter:
    """The users page: approving, disabling, roles and setup codes (WEB-01). Administrators only.

    These are the administrator's decisions: no tool of the model reaches them (AGT-04). Each is
    recorded with the administrator who made it.
    """
    router = APIRouter(prefix="/api/users", tags=["users"])
    users = application.users

    def actor(user: Annotated[User | None, Depends(access.admin)]) -> int:
        # In development without an administrator nobody can stand for one.
        if user is None:
            raise PageError(403, NO_ADMIN, code="no_admin")
        return user.id

    Actor = Annotated[int, Depends(actor)]

    def summary(user: User) -> UserSummary:
        return UserSummary.of(user, user.id in application.credentials.holders())

    @router.get("")
    def list_users(admin: Actor) -> list[UserSummary]:
        holders = application.credentials.holders()
        return [UserSummary.of(user, user.id in holders) for user in users.all()]

    @router.post("/{user_id}/approve")
    def approve(user_id: int, admin: Actor) -> UserSummary:
        """Let a waiting or disabled user sign in."""
        return summary(users.approve(user_id, admin))

    @router.post("/{user_id}/disable")
    def disable(user_id: int, admin: Actor) -> UserSummary:
        """Stop a user from signing in. Their sessions stop working at once."""
        return summary(users.disable(user_id, admin))

    @router.post("/{user_id}/role")
    def set_role(user_id: int, choice: RoleChoice, admin: Actor) -> UserSummary:
        return summary(users.set_role(user_id, choice.role, admin))

    @router.post("/{user_id}/setup-code")
    def setup_code(user_id: int, admin: Actor) -> SetupCodeInfo:
        """A one-time code for the user to set a new password and authenticator app with."""
        code = application.authenticator.setup_code(user_id, admin)
        hours = int(SETUP_CODE_LIFETIME.total_seconds() // 3600)
        return SetupCodeInfo(login=users.get(user_id).login, code=code, hours=hours)

    return router
