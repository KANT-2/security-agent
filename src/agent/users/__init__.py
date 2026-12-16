"""Users of the web page and their approval (#68).

Users are many, and only those an administrator approved may sign in. The first administrator is
made from the command line. Approving, disabling and changing roles are never model tools. How
users prove who they are (a password or single sign-on) is undecided (WEB-01).
"""

from agent.users.preference_choices import PREFERENCE_CHOICES
from agent.users.preference_store import PreferenceStore
from agent.users.role import Role
from agent.users.session_store import SessionStore
from agent.users.user import User
from agent.users.user_action import UserAction
from agent.users.user_error import UserError
from agent.users.user_event import UserEvent
from agent.users.user_status import UserStatus
from agent.users.user_store import UserStore

__all__ = [
    "PREFERENCE_CHOICES",
    "PreferenceStore",
    "Role",
    "SessionStore",
    "User",
    "UserAction",
    "UserError",
    "UserEvent",
    "UserStatus",
    "UserStore",
]
