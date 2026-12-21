from fastapi import Request

from agent.application import Application
from agent.users import User, UserError
from agent.web.page_error import PageError

SESSION_COOKIE = "vuln_agent_session"
BROWSER_COOKIE = "vuln_agent_browser"
NOT_SIGNED_IN = "Sign in to use this page"
ADMIN_ONLY = "Only an administrator can do this"


class PageAccess:
    """Who uses the page, for the routes to depend on (WEB-01).

    In production, the user signed in with the session cookie: every API but signing in needs
    one, and the administrator's APIs an administrator. A session stops working once its user is
    disabled, as the user is read again on every request.

    In development (VULN_AGENT_PRODUCTION=false) nobody signs in. The page opens only on this
    computer and stands for the first administrator, None until there is one, and whoever opens it
    makes the administrator's decisions.
    """

    def __init__(self, application: Application, production: bool) -> None:
        self.application = application
        self.production = production

    def user(self, request: Request) -> User | None:
        """The page's user. Raises 401 in production without a session that works."""
        if not self.production:
            return self.first_admin()
        token = request.cookies.get(SESSION_COOKIE)
        if not token:
            raise PageError(401, NOT_SIGNED_IN, code="not_signed_in")
        try:
            return self.application.sessions.user(token)
        except UserError:
            raise PageError(401, NOT_SIGNED_IN, code="not_signed_in") from None

    def admin(self, request: Request) -> User | None:
        """The page's user if an administrator. Raises 403 in production otherwise."""
        user = self.user(request)
        if self.production and (user is None or not user.is_admin):
            raise PageError(403, ADMIN_ONLY, code="admin_only")
        return user

    def first_admin(self) -> User | None:
        user = self.application.page_user()
        return None if user is None else self.application.users.get(user)
