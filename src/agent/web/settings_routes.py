from collections.abc import Sequence
from typing import Annotated

from fastapi import APIRouter, Depends

from agent.application import Application
from agent.users import User
from agent.web.chat_routes import NO_USER
from agent.web.page_access import PageAccess
from agent.web.page_error import PageError
from agent.web.result_choice import ResultChoice
from agent.web.user_settings import UserSettings


def settings_router(
    application: Application,
    scan_hours: float | None = None,
    scan_channels: Sequence[str] = (),
    access: PageAccess | None = None,
) -> APIRouter:
    """The settings of the page's user: the signed-in user, or in development the first
    administrator (WEB-01). Without `access` the page is in development.

    Only this page changes them, never the model (AGT-04): turning results off can stop the
    scheduled scan. 404 while there is no user to keep settings for.
    """
    router = APIRouter(prefix="/api/settings", tags=["settings"])
    channels = list(scan_channels)
    page = access or PageAccess(application, production=False)

    def page_user(user: Annotated[User | None, Depends(page.user)]) -> int:
        if user is None:
            raise PageError(404, NO_USER, code="no_admin")
        return user.id

    UserId = Annotated[int, Depends(page_user)]

    def settings(user: int) -> UserSettings:
        return UserSettings(
            receive_results=application.result_deliveries.receives(user),
            others_receive=any(other != user for other in application.result_recipients()),
            channels=channels,
            interval_hours=scan_hours,
        )

    @router.get("")
    def read_settings(user: UserId) -> UserSettings:
        return settings(user)

    @router.post("/results")
    def choose_results(choice: ResultChoice, user: UserId) -> UserSettings:
        """Receive scheduled scan results in the main conversation, or stop (WEB-02).

        Results told while stopped are not posted later. With nobody receiving them and no
        channel, the scheduled scan waits until someone does (OPS-01).
        """
        application.result_deliveries.choose(user, choice.receive)
        return settings(user)

    return router
