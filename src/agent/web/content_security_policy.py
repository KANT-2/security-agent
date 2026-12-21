from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

# The page and everything it loads come from this app. The build inlines icons and small font
# files as data: addresses, which send no request.
POLICY = (
    "default-src 'self'; img-src 'self' data:; font-src 'self' data:; object-src 'none';"
    " base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)


class ContentSecurityPolicy:
    """Tells the browser to load nothing from other addresses (#133).

    The chat already shows a model's images as text (SEC-06). This is the second wall: if anything
    on the page still pointed at another address, the browser would refuse the request, so what a
    model wrote cannot leave by being shown. No other page may show this one in a frame either,
    where it could lead a click onto a button here.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_policy(message: Message) -> None:
            if message["type"] == "http.response.start":
                MutableHeaders(scope=message)["Content-Security-Policy"] = POLICY
            await send(message)

        await self.app(scope, receive, send_with_policy)
