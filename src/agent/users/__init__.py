"""Users of the web page, their approval and how they sign in (#68, WEB-01).

Users are many, and only those an administrator approved may sign in. The first administrator is
made from the command line. Approving, disabling and changing roles are never model tools. Users
sign in with a password and an authenticator app, both required.
"""

from agent.users.authenticator import SETUP_CODE_LIFETIME, Authenticator
from agent.users.browser_store import BrowserStore
from agent.users.credential import Credential
from agent.users.credential_store import CredentialStore
from agent.users.enrollment import Enrollment
from agent.users.login_attempt_log import LoginAttemptLog
from agent.users.login_outcome import LoginOutcome
from agent.users.password_hasher import PasswordHasher
from agent.users.preference_choices import PREFERENCE_CHOICES
from agent.users.preference_store import PreferenceStore
from agent.users.role import Role
from agent.users.secret_box import SecretBox
from agent.users.session_store import SessionStore
from agent.users.sign_in_error import SignInError
from agent.users.signed_up import SignedUp
from agent.users.totp import Totp
from agent.users.user import User
from agent.users.user_action import UserAction
from agent.users.user_error import UserError
from agent.users.user_event import UserEvent
from agent.users.user_status import UserStatus
from agent.users.user_store import UserStore

__all__ = [
    "PREFERENCE_CHOICES",
    "SETUP_CODE_LIFETIME",
    "Authenticator",
    "BrowserStore",
    "Credential",
    "CredentialStore",
    "Enrollment",
    "LoginAttemptLog",
    "LoginOutcome",
    "PasswordHasher",
    "PreferenceStore",
    "Role",
    "SecretBox",
    "SessionStore",
    "SignInError",
    "SignedUp",
    "Totp",
    "User",
    "UserAction",
    "UserError",
    "UserEvent",
    "UserStatus",
    "UserStore",
]
