from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from agent.web.error_body import error_body
from agent.web.page_error import PageError

LARGEST_BODY = 1024 * 1024


class BodySizeLimit:
    """Refuses requests with a body over 1 MiB, far more than the page ever sends (WEB-01).

    A body is read into memory before the app knows who sent it, so without a limit anyone who
    reaches the page could fill the memory.
    """

    def __init__(self, app: ASGIApp, largest: int = LARGEST_BODY) -> None:
        self.app = app
        self.largest = largest

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        too_large = PageError(413, "The request is too large", code="body_too_large")
        declared = Headers(scope=scope).get("content-length", "")
        if declared.isascii() and declared.isdigit() and int(declared[:20]) > self.largest:
            body = error_body(too_large.detail, too_large.code)
            await JSONResponse(body, status_code=413)(scope, receive, send)
            return
        read = 0

        async def receive_limited() -> Message:
            # A body sent in chunks declares no length.
            nonlocal read
            message = await receive()
            read += len(message.get("body", b""))
            if read > self.largest:
                raise too_large
            return message

        await self.app(scope, receive_limited, send)
