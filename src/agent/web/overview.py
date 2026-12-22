from datetime import datetime

from pydantic import BaseModel

from agent.web.package_standing_view import PackageStandingView
from agent.web.server_standing_view import ServerStandingView


class Overview(BaseModel):
    """Where all servers stand, and what to fix first over all of them (WEB-01)."""

    servers: list[ServerStandingView]
    # What to fix first at the top.
    packages: list[PackageStandingView]
    # When the list of exploited vulnerabilities was downloaded. None without one: then no package
    # is told as exploited, and that says nothing.
    exploited_at: datetime | None
