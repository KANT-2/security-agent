import segno
from fastapi import APIRouter, HTTPException, Request, Response

from agent.application import Application
from agent.web.enrollment_info import EnrollmentInfo
from agent.web.enrollment_request import EnrollmentRequest
from agent.web.page_access import SESSION_COOKIE, PageAccess
from agent.web.page_session import PageSession
from agent.web.page_user import PageUser
from agent.web.recovery_codes import RecoveryCodes
from agent.web.set_up_form import SetUpForm
from agent.web.sign_in_form import SignInForm
from agent.web.sign_up_form import SignUpForm


def auth_router(application: Application, access: PageAccess) -> APIRouter:
    """Signing up, in and out, and setting up with a setup code (WEB-01). The only APIs that need
    no session.

    The session is a cookie scripts cannot read (HttpOnly) and other sites cannot make the browser
    send (SameSite=Strict); in production only over HTTPS (Secure), which the proxy in front
    gives. Changes need the page's header too (RequestGuard). Codes, passwords and tokens are never
    logged, and a refused sign-in says the same whatever was wrong (SignInError).
    """
    router = APIRouter(prefix="/api/auth", tags=["auth"])
    authenticator = application.authenticator
    sessions = application.sessions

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
    def enroll(form: EnrollmentRequest) -> EnrollmentInfo:
        """A new authenticator app secret for signing up or setting up. Nothing is saved."""
        enrollment = authenticator.enroll(form.login)
        return EnrollmentInfo(
            token=enrollment.token, secret=enrollment.secret, qr=_qr_rows(enrollment.uri)
        )

    @router.post("/sign-up", status_code=201)
    def sign_up(form: SignUpForm) -> RecoveryCodes:
        """Ask for an account. It waits for an administrator's approval before it can sign in."""
        signed_up = authenticator.sign_up(form.login, form.password, form.token, form.code)
        return RecoveryCodes(codes=list(signed_up.recovery_codes))

    @router.post("/sign-in")
    def sign_in(form: SignInForm, request: Request, response: Response) -> PageSession:
        token = authenticator.sign_in(form.login, form.password, form.code)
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
        return PageSession(production=access.production, user=PageUser.of(sessions.user(token)))

    @router.post("/sign-out", status_code=204)
    def sign_out(request: Request, response: Response) -> None:
        if token := request.cookies.get(SESSION_COOKIE):
            sessions.end(token)
        response.delete_cookie(
            SESSION_COOKIE, path="/", secure=access.production, httponly=True, samesite="strict"
        )

    @router.post("/set-up")
    def set_up(form: SetUpForm) -> RecoveryCodes:
        """Set a new password and authenticator app with a setup code. Every session ends."""
        codes = authenticator.set_up(
            form.login, form.setup_code, form.password, form.token, form.code
        )
        return RecoveryCodes(codes=list(codes))

    return router


def _qr_rows(uri: str) -> list[str]:
    """The QR code of `uri` as rows of 1 and 0. Always a full QR code: apps cannot read micro ones."""
    code = segno.make_qr(uri, error="m")
    return ["".join("1" if module else "0" for module in row) for row in code.matrix]
