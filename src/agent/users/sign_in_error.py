from agent.users.login_outcome import LoginOutcome
from agent.users.user_error import UserError

MESSAGES = {
    LoginOutcome.WRONG: "The login, password or code is wrong",
    LoginOutcome.LOCKED: "Too many failed attempts: wait 15 minutes and try again",
    LoginOutcome.PENDING: "An administrator has not approved this account yet",
    LoginOutcome.DISABLED: "This account is disabled",
}


class SignInError(UserError):
    """Signing in or setting up failed (WEB-01).

    A wrong login, password, code or setup code gives the same message, so the answer does not
    tell which logins exist or which part was wrong. Waiting for approval and being disabled are
    told only to someone who gave everything right.
    """

    def __init__(self, outcome: LoginOutcome) -> None:
        super().__init__(MESSAGES[outcome])
        self.outcome = outcome
