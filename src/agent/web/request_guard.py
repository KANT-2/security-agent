import logging
from collections.abc import Iterable

from starlette.datastructures import Headers
from starlette.responses import PlainTextResponse
from starlette.types import ASGIApp, Receive, Scope, Send

HEADER = "x-vuln-agent"
# What proxies add to the requests they pass on.
FORWARDED = ("forwarded", "x-forwarded-for", "x-forwarded-host", "x-real-ip")
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
log = logging.getLogger("uvicorn.error")


class RequestGuard:
    """Refuses requests to other host names, and changes without the `X-Vuln-Agent` header.

    The host check stops a page on another site from reaching the app by pointing its own name
    at this computer. The header check stops another site from making a browser send a change:
    browsers send custom headers only from the same origin, and no cross-origin access is
    configured (CSRF).

    With `local_only`, as in development, where nobody signs in, requests a proxy passed on are
    refused too: a proxy may name this computer as the host, and whoever came through it would be
    the administrator.
    """

    def __init__(self, app: ASGIApp, hosts: Iterable[str], local_only: bool = False) -> None:
        self.app = app
        self.local_only = local_only
        self.hosts = frozenset(host.lower() for host in hosts)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        host = _host_name(headers.get("host", ""))
        if host not in self.hosts:
            log.warning("Refused host %r. Allow it with --allow-host if it is your proxy.", host)
            message = f"Host {host!r} is not allowed. Restart with --allow-host {host} to allow it."
            await PlainTextResponse(message, status_code=400)(scope, receive, send)
            return
        if self.local_only and any(name in headers for name in FORWARDED):
            log.warning("Refused a request that came through a proxy in development mode")
            message = "Development mode is for this computer only, not through a proxy."
            await PlainTextResponse(message, status_code=403)(scope, receive, send)
            return
        changes = scope["type"] == "http" and scope["method"] not in SAFE_METHODS
        if changes and headers.get(HEADER) != "1":
            response = PlainTextResponse(f"Missing the {HEADER} header", status_code=403)
            await response(scope, receive, send)
            return
        await self.app(scope, receive, send)


def _host_name(value: str) -> str:
    """The name in a Host header, without the port. IPv6 addresses keep their brackets."""
    if value.startswith("["):
        return value[: value.find("]") + 1].lower()
    return value.rsplit(":", 1)[0].lower() if value.count(":") == 1 else value.lower()
