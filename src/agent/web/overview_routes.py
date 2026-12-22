from dataclasses import asdict

from fastapi import APIRouter

from agent.application import Application
from agent.web.overview import Overview
from agent.web.package_standing_view import PackageStandingView
from agent.web.place_standing_view import PlaceStandingView
from agent.web.server_standing_view import ServerStandingView


def overview_router(application: Application) -> APIRouter:
    """The administrator's first page: where all servers stand (WEB-01).

    Read from what scans stored, so no server is connected to and no model takes part (AGT-03).
    The app serves it to administrators only, as it names every server.
    """
    router = APIRouter(prefix="/api/overview", tags=["overview"])

    @router.get("")
    def read_overview() -> Overview:
        exploited, updated_at = application.kev.load() or (frozenset[str](), None)
        servers, packages = application.overview.read(exploited)
        return Overview(
            servers=[
                ServerStandingView(
                    name=each.server,
                    judged_at=each.judged_at,
                    to_fix=each.to_fix,
                    malicious=each.malicious,
                    severity=each.severity,
                    unknowns=each.unknowns,
                    unreachable=each.unreachable,
                )
                for each in servers
            ],
            packages=[PackageStandingView(**asdict(each)) for each in packages],
            exploited_at=updated_at,
        )

    @router.get("/places")
    def read_places(package: str, family: str = "") -> list[PlaceStandingView]:
        """The servers that have one package to fix, the most severe first."""
        return [
            PlaceStandingView(**asdict(each))
            for each in application.overview.places(package, family)
        ]

    return router
