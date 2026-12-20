from collections.abc import Sequence

from fastapi import APIRouter, HTTPException

from agent.application import Application
from agent.web.chat_routes import NO_USER
from agent.web.result_choice import ResultChoice
from agent.web.user_settings import UserSettings


def settings_router(
    application: Application,
    scan_hours: float | None = None,
    scan_channels: Sequence[str] = (),
) -> APIRouter:
    """The settings of the page's user: the first administrator until sign-in is decided (WEB-01).

    Only this page changes them, never the model (AGT-04): turning results off can stop the
    scheduled scan. 404 while there is no user to keep settings for.
    """
    router = APIRouter(prefix="/api/settings", tags=["settings"])
    channels = list(scan_channels)

    def page_user() -> int:
        user = application.page_user()
        if user is None:
            raise HTTPException(404, NO_USER)
        return user

    def settings(user: int) -> UserSettings:
        return UserSettings(
            receive_results=application.result_deliveries.receives(user),
            channels=channels,
            interval_hours=scan_hours,
        )

    @router.get("")
    def read_settings() -> UserSettings:
        return settings(page_user())

    @router.post("/results")
    def choose_results(choice: ResultChoice) -> UserSettings:
        """Receive scheduled scan results in the main conversation, or stop (WEB-02).

        Results told while stopped are not posted later. With nobody receiving them and no
        channel, the scheduled scan waits until someone does (OPS-01).
        """
        user = page_user()
        application.result_deliveries.choose(user, choice.receive)
        return settings(user)

    return router
