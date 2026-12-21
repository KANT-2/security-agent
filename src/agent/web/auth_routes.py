from collections.abc import Callable
from typing import TypeVar

import anyio
import segno
from fastapi import APIRouter, HTTPException, Request, Response

from agent.application import Application
from agent.web.enrollment_info import EnrollmentInfo
from agent.web.enrollment_request import EnrollmentRequest
from agent.web.page_access import BROWSER_COOKIE, SESSION_COOKIE, PageAccess
from agent.web.page_error import PageError
from agent.web.page_session import PageSession
from agent.web.page_user import PageUser
from agent.web.recovery_codes import RecoveryCodes
from agent.web.set_up_form import SetUpForm
from agent.web.sign_in_form import SignInForm
from agent.web.sign_up_form import SignUpForm

# Checking a password takes 64 MiB and a fifth of a second on purpose, and anyone may ask for it.
MOST_AT_ONCE = 4
MOST_WAITING = 40

T = TypeVar("T")


def auth_router(application: Application, access: PageAccess) -> APIRouter:
    """Signing up, in and out, and setting up with a setup code (WEB-01). The only APIs that need
    no session.

    The session is a cookie scripts cannot read (HttpOnly) and other sites cannot make the browser
    send (SameSite=Strict); in production only over HTTPS (Secure), which the proxy in front
    gives. Changes need the page's header too (RequestGuard). Codes, passwords and tokens are never
    logged, and a refused sign-in says the same whatever was wrong (SignInError).

    A second cookie names a browser the user got in from, so that others' failures do not lock it
    (BrowserStore). It opens nothing by itself.

    These run a few at a time in threads of their own: anyone can call them, and the page of those
    signed in must go on however many do.
    """
    router = APIRouter(prefix="/api/auth", tags=["auth"])
    authenticator = application.authenticator
    sessions = application.sessions
    lane = anyio.CapacityLimiter(MOST_AT_ONCE)
    inside = 0

    async def run(work: Callable[[], T]) -> T:
        # Counted here, as the limiter counts a request as waiting only a moment later: many at
        # once would all find nobody waiting.
        nonlocal inside
        if inside >= MOST_AT_ONCE + MOST_WAITING:
            raise PageError(503, "Too many people are signing in", code="sign_in_busy")
        inside += 1
        try:
            return await anyio.to_thread.run_sync(work, limiter=lane)
        finally:
            inside -= 1

    def keep_browser(response: Response, login: str) -> None:
        response.set_cookie(
            BROWSER_COOKIE,
            authenticator.remember_browser(login),
            max_age=int(authenticator.browsers.lifetime.total_seconds()),
            path="/api/auth",
            secure=access.production,
            httponly=True,
            samesite="strict",
        )

    @router.get("")
    def page_session(request: Request) -> PageSession:
        """Who the page is for. Never 401: the page asks to sign in when `user` is None."""
        if not access.production:
            admin = access.first_admin()
            return PageSession(production=False, user=PageUser.of(admin) if admin else None)
        try:
            user = access.user(request)
        except HTTPException:
            user = None  # No session, or one that ended: the page asks to sign in.
        return PageSession(production=True, user=PageUser.of(user) if user else None)

    @router.post("/enroll")
    async def enroll(form: EnrollmentRequest) -> EnrollmentInfo:
        """A new authenticator app secret for signing up or setting up. Nothing is saved."""

        def work() -> EnrollmentInfo:
            enrollment = authenticator.enroll(form.login)
            return EnrollmentInfo(
                token=enrollment.token, secret=enrollment.secret, qr=_qr_rows(enrollment.uri)
            )

        return await run(work)

    @router.post("/sign-up", status_code=201)
    async def sign_up(form: SignUpForm, response: Response) -> RecoveryCodes:
        """Ask for an account. It waits for an administrator's approval before it can sign in."""

        def work() -> RecoveryCodes:
            signed_up = authenticator.sign_up(form.login, form.password, form.token, form.code)
            keep_browser(response, form.login)
            return RecoveryCodes(codes=list(signed_up.recovery_codes))

        return await run(work)

    @router.post("/sign-in")
    async def sign_in(form: SignInForm, request: Request, response: Response) -> PageSession:
        def work() -> PageSession:
            browser = request.cookies.get(BROWSER_COOKIE)
            token = authenticator.sign_in(form.login, form.password, form.code, browser)
            if earlier := request.cookies.get(SESSION_COOKIE):
                sessions.end(earlier)
            response.set_cookie(
                SESSION_COOKIE,
                token,
                max_age=int(sessions.lifetime.total_seconds()),
                path="/",
                secure=access.production,
                httponly=True,
                samesite="strict",
            )
            keep_browser(response, form.login)
            return PageSession(production=access.production, user=PageUser.of(sessions.user(token)))

        return await run(work)

    @router.post("/sign-out", status_code=204)
    def sign_out(request: Request, response: Response) -> None:
        if token := request.cookies.get(SESSION_COOKIE):
            sessions.end(token)
        response.delete_cookie(
            SESSION_COOKIE, path="/", secure=access.production, httponly=True, samesite="strict"
        )

    @router.post("/set-up")
    async def set_up(form: SetUpForm, response: Response) -> RecoveryCodes:
        """Set a new password and authenticator app with a setup code. Every session ends."""

        def work() -> RecoveryCodes:
            codes = authenticator.set_up(
                form.login, form.setup_code, form.password, form.token, form.code
            )
            keep_browser(response, form.login)
            return RecoveryCodes(codes=list(codes))

        return await run(work)

    return router


def _qr_rows(uri: str) -> list[str]:
    """The QR code of `uri` as rows of 1 and 0. Always a full QR code: apps cannot read micro ones."""
    code = segno.make_qr(uri, error="m")
    return ["".join("1" if module else "0" for module in row) for row in code.matrix]
