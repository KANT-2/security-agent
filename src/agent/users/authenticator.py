import base64
import re
import secrets
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import timedelta
from threading import Lock
from typing import NoReturn

from agent.users.browser_store import BrowserStore
from agent.users.credential import Credential
from agent.users.credential_store import CredentialStore
from agent.users.enrollment import Enrollment
from agent.users.login_attempt_log import LoginAttemptLog
from agent.users.login_outcome import LoginOutcome
from agent.users.password_hasher import PasswordHasher, check_password
from agent.users.secret_box import SecretBox
from agent.users.session_store import SessionStore
from agent.users.sign_in_error import SignInError
from agent.users.signed_up import SignedUp
from agent.users.totp import Totp
from agent.users.user import User
from agent.users.user_error import UserError
from agent.users.user_status import UserStatus
from agent.users.user_store import LOGIN, UserStore

# Wrong attempts for one login name within LOCK_WINDOW lock it until they are older. Those from
# each browser the user got in from before are counted apart.
MOST_FAILURES = 5
LOCK_WINDOW = timedelta(minutes=15)
# How long the page has to send back the first code of a new authenticator app.
ENROLLMENT_SECONDS = 15 * 60
SETUP_CODE_LIFETIME = timedelta(hours=24)
RECOVERY_CODES = 10
RECOVERY_LENGTH = 10
# Without letters easily taken for others (0/O, 1/I/L), in groups of four or five.
ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"


class Authenticator:
    """Signs users in with a password and an authenticator app, both required (WEB-01).

    Signing up sets the login, the password and the app together; the user then waits for an
    administrator. Each new app comes with ten one-time recovery codes. A user who lost both, or
    the password, gets a setup code from an administrator, or from the command line for the first
    administrator, and sets a new password and a new app with it at once: no password alone ever
    lets anyone in. Every attempt is recorded, and failures lock the login name for a while, except
    in the browsers the user got in from before.
    """

    def __init__(
        self,
        users: UserStore,
        credentials: CredentialStore,
        sessions: SessionStore,
        attempts: LoginAttemptLog,
        browsers: BrowserStore,
        box: SecretBox,
        hasher: PasswordHasher,
    ) -> None:
        self.users = users
        self.credentials = credentials
        self.sessions = sessions
        self.attempts = attempts
        self.box = box
        self.hasher = hasher
        self.browsers = browsers
        # Attempts being checked now, by login name and browser: see _attempt.
        self._running: Counter[tuple[str, int | None]] = Counter()
        self._counting = Lock()

    def enroll(self, login: str) -> Enrollment:
        """A new authenticator app secret for the page to show as a QR code. Nothing is saved:
        the secret comes back sealed with the first code, within 15 minutes."""
        totp = Totp.generate()
        token = base64.urlsafe_b64encode(self.box.seal(totp.secret)).decode()
        return Enrollment(token, totp.uri(login), totp.base32)

    def sign_up(self, login: str, password: str, enrollment: str, code: str) -> SignedUp:
        """Add a user who waits for approval. Raises UserError if anything is not right."""
        check_password(password)
        secret, step = self._confirmed(enrollment, code)
        codes = _recovery_codes()
        user = self.credentials.sign_up(
            login, self.hasher.hash(password), self.box.seal(secret), codes, step
        )
        return SignedUp(user, codes)

    def sign_in(self, login: str, password: str, code: str, browser: str | None = None) -> str:
        """Return the token of a new session. `code` is the app's code or a recovery code.
        `browser` is what remember_browser gave this browser earlier, if anything.

        `code` may also be the recovery codes pasted together, as the page saves them: the first
        one not used yet is spent, and the attempt counts once, right or wrong.

        Raises SignInError: wrong, locked, or, once everything was right, waiting for approval or
        disabled. The token is a secret: hand it to the browser and never log it.
        """
        name = _name(login)
        user = self._find(name)
        credential = self.credentials.current(user.id) if user else None
        known = self.browsers.find(browser, credential.id) if browser and credential else None
        with self._attempt(name, known):
            return self._signed_in(name, user, credential, password, code, known)

    def _signed_in(
        self,
        name: str | None,
        user: User | None,
        credential: Credential | None,
        password: str,
        code: str,
        browser: int | None,
    ) -> str:
        if not self.hasher.matches(credential.password_hash if credential else None, password):
            self._wrong(name, user, "password" if user else "no user", browser)
        assert user is not None and credential is not None
        recovery_codes = _recovery_codes_in(code)
        if recovery_codes:
            if not any(
                self.credentials.spend_recovery_code(credential.id, one) for one in recovery_codes
            ):
                self._wrong(name, user, "recovery code", browser)
            detail = "recovery code"
        else:
            step = Totp(self.box.unseal(credential.otp_secret)).matching_step(code)
            if step is None:
                self._wrong(name, user, "code", browser)
            if not self.credentials.spend_step(credential.id, step):
                self._wrong(name, user, "code used before", browser)
            detail = ""
        if user.status is not UserStatus.APPROVED:
            outcome = (
                LoginOutcome.PENDING if user.status is UserStatus.PENDING else LoginOutcome.DISABLED
            )
            self.attempts.record(name, user.id, outcome, detail, browser)
            raise SignInError(outcome)
        token = self.sessions.start(user.id)
        self.attempts.record(name, user.id, LoginOutcome.SIGNED_IN, detail, browser)
        return token

    def remember_browser(self, login: str) -> str:
        """Return a token for the browser to keep, now that the user signed up, signed in or set
        up in it. Give it back to sign_in: others' failures then do not lock this browser."""
        credential = self.credentials.current(self.users.find(login).id)
        assert credential is not None
        return self.browsers.remember(credential.id)

    def set_up(
        self, login: str, setup_code: str, password: str, enrollment: str, code: str
    ) -> tuple[str, ...]:
        """Set a new password and authenticator app with a setup code, and return the new
        recovery codes. The user is signed out everywhere. Approval does not change.

        A locked login name can be set up: a setup code is the way back in for a user whom others
        keep locked, and is too long to guess.
        """
        check_password(password)
        secret, step = self._confirmed(enrollment, code)
        name = _name(login)
        user = self._find(name)
        code_id = self.credentials.setup_code(user.id, setup_code) if user else None
        if code_id is None:
            self._wrong(name, user, "setup code" if user else "setup code, no user")
        assert user is not None
        codes = _recovery_codes()
        self.credentials.replace(
            user.id, code_id, self.hasher.hash(password), self.box.seal(secret), codes, step
        )
        self.attempts.record(name, user.id, LoginOutcome.SET_UP)
        return codes

    def setup_code(self, user_id: int, actor: int | None) -> str:
        """Make a one-time setup code for the user, good for 24 hours, replacing any earlier one.

        `actor` must be an approved administrator, or None for the command line. The code is a
        secret: give it to the user directly and never log it.
        """
        user = self.users.get(user_id)
        if actor is not None and not self.users.get(actor).is_admin:
            raise UserError("Only an approved administrator can do this", code="admin_only")
        code = _code(16, 4)
        self.credentials.add_setup_code(user.id, code, actor, SETUP_CODE_LIFETIME)
        return code

    def _confirmed(self, enrollment: str, code: str) -> tuple[bytes, int]:
        """The new app's secret, and the step of its code. Raises UserError otherwise."""
        try:
            secret = self.box.unseal(
                base64.urlsafe_b64decode(enrollment.encode()), seconds=ENROLLMENT_SECONDS
            )
        except (ValueError, UserError):
            raise UserError(
                "The authenticator app setup expired or was not made here: start again",
                code="enrollment_expired",
            ) from None
        step = Totp(secret).matching_step(code)
        if step is None:
            raise UserError(
                "The code does not match the authenticator app: check the app's time",
                code="code_mismatch",
            )
        return secret, step

    @contextmanager
    def _attempt(self, name: str | None, browser: int | None) -> Iterator[None]:
        """Check one attempt to sign in. Raises SignInError while the login name is locked.

        Attempts still being checked count as failures: many sent at once would otherwise all
        pass before the first of them is recorded. One web server runs, so memory is enough.
        """
        if name is None:
            yield
            return
        key = (name, browser)
        with self._counting:
            self._running[key] += 1
            running = self._running[key]
        try:
            if self.attempts.failures(name, LOCK_WINDOW, browser) + running > MOST_FAILURES:
                self.attempts.record(name, None, LoginOutcome.LOCKED, browser=browser)
                raise SignInError(LoginOutcome.LOCKED)
            yield
        finally:
            with self._counting:
                self._running[key] -= 1
                if not self._running[key]:
                    del self._running[key]

    def _find(self, name: str | None) -> User | None:
        if name is None:
            return None
        try:
            return self.users.find(name)
        except UserError:
            return None

    def _wrong(
        self, name: str | None, user: User | None, detail: str, browser: int | None = None
    ) -> NoReturn:
        self.attempts.record(name, user.id if user else None, LoginOutcome.WRONG, detail, browser)
        raise SignInError(LoginOutcome.WRONG)


def _name(login: str) -> str | None:
    """The login name as kept in the attempts, None if not a valid login."""
    return login if LOGIN.fullmatch(login) else None


def _recovery_codes() -> tuple[str, ...]:
    return tuple(_code(RECOVERY_LENGTH, 5) for _ in range(RECOVERY_CODES))


def _code(length: int, group: int) -> str:
    """A random code of letters and digits in dashed groups: 10 characters carry 49 bits."""
    raw = "".join(secrets.choice(ALPHABET) for _ in range(length))
    return "-".join(raw[i : i + group] for i in range(0, length, group))


def _recovery_codes_in(code: str) -> list[str]:
    """The recovery codes in `code`, empty when it is the app's code.

    Recovery codes are 10 characters, the app's codes 6 digits; dashes, spaces and line breaks
    aside. Several recovery codes in a row are a pasted list of them, up to as many as one
    credential has: browsers put a pasted list in one line with or without spaces.
    """
    raw = re.sub(r"[\s-]", "", code)
    if not raw or len(raw) % RECOVERY_LENGTH or len(raw) > RECOVERY_LENGTH * RECOVERY_CODES:
        return []
    return [raw[i : i + RECOVERY_LENGTH] for i in range(0, len(raw), RECOVERY_LENGTH)]
