from pydantic import BaseModel

from agent.web.package_fix_view import PackageFixView


class ServerFixes(BaseModel):
    """What there is to fix on a server by package, as the last scans stored it (REM-01).

    `unsettled` says why there may be more: an empty list alone does not make a server safe
    (CHK-04).
    """

    packages: list[PackageFixView]
    unsettled: str | None
