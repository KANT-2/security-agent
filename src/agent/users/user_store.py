import re

import psycopg

from agent.storage import Database
from agent.users.end_sessions import end_sessions
from agent.users.role import Role
from agent.users.user import User
from agent.users.user_action import UserAction
from agent.users.user_error import UserError
from agent.users.user_event import UserEvent
from agent.users.user_status import UserStatus

LOGIN = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
# Anyone may sign up, so the users waiting for an administrator are limited (WEB-01).
MOST_PENDING = 20

COLUMNS = "id, login, role, status, created_at, approved_by, approved_at"


class UserStore:
    """Who may use the web page, and who approved them (#68).

    Anyone may sign up, but only an approved administrator approves, disables or changes the role
    of a user. These are never tools of the model (SEC-06). Every change is kept in user_events,
    which the app role cannot change. Users prove who they are with a password and an
    authenticator app (Authenticator, WEB-01).
    """

    def __init__(self, database: Database) -> None:
        self.database = database

    def sign_up(self, login: str) -> User:
        """Add a user who waits for an administrator. Raises UserError if the login is taken or
        too many already wait."""
        with self.database.transaction() as connection:
            return add_pending(connection, login)

    def create_admin(self, login: str) -> User:
        """Add the first administrator, approved by nobody, from the command line.

        Later administrators are approved by an existing one, so this raises UserError once an
        approved administrator exists, or if the login is taken.
        """
        _check_login(login)
        with self.database.transaction() as connection:
            # Two first administrators created at once would both see none.
            connection.execute("LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE")
            if _admin_count(connection):
                raise UserError("An administrator exists: ask them to approve new users")
            try:
                row = connection.execute(
                    f"INSERT INTO users (login, role, status, approved_at)"
                    f" VALUES (%s, 'admin', 'approved', now()) RETURNING {COLUMNS}",
                    (login,),
                ).fetchone()
            except psycopg.errors.UniqueViolation:
                raise UserError(f"The login {login!r} is taken", code="login_taken") from None
            user = user_from_row(row)
            record_event(connection, user.id, UserAction.CREATE_ADMIN, role=Role.ADMIN)
        return user

    def get(self, user_id: int) -> User:
        """Raises UserError if there is no such user."""
        with self.database.transaction() as connection:
            return _get(connection, user_id)

    def find(self, login: str) -> User:
        """Raises UserError if there is no such user."""
        with self.database.transaction() as connection:
            row = connection.execute(
                f"SELECT {COLUMNS} FROM users WHERE login = %s", (login,)
            ).fetchone()
        if row is None:
            raise UserError(f"There is no user {login!r}", code="user_missing")
        return user_from_row(row)

    def all(self) -> list[User]:
        """Every user, ordered by login."""
        with self.database.transaction() as connection:
            rows = connection.execute(f"SELECT {COLUMNS} FROM users ORDER BY login").fetchall()
        return [user_from_row(row) for row in rows]

    def pending(self) -> list[User]:
        """The users waiting for approval, oldest first."""
        with self.database.transaction() as connection:
            rows = connection.execute(
                f"SELECT {COLUMNS} FROM users WHERE status = 'pending' ORDER BY created_at, id"
            ).fetchall()
        return [user_from_row(row) for row in rows]

    def first_admin(self) -> User | None:
        """The approved administrator made first, or None while there is none."""
        with self.database.transaction() as connection:
            row = connection.execute(
                f"SELECT {COLUMNS} FROM users WHERE role = 'admin' AND status = 'approved'"
                " ORDER BY created_at, id LIMIT 1"
            ).fetchone()
        return user_from_row(row) if row else None

    def approve(self, user_id: int, actor: int) -> User:
        """Let a pending or disabled user sign in. Raises UserError unless `actor` is an admin."""
        with self.database.transaction() as connection:
            _require_admin(connection, actor)
            user = _get(connection, user_id, lock=True)
            if user.status is UserStatus.APPROVED:
                raise UserError(f"{user.login} is already approved", code="already_approved")
            row = connection.execute(
                f"UPDATE users SET status = 'approved', approved_by = %s, approved_at = now()"
                f" WHERE id = %s RETURNING {COLUMNS}",
                (actor, user_id),
            ).fetchone()
            record_event(connection, user_id, UserAction.APPROVE, actor)
        return user_from_row(row)

    def disable(self, user_id: int, actor: int) -> User:
        """Stop a user from signing in. Their sessions end at once, and stay ended if the user is
        approved again.

        Raises UserError unless `actor` is an admin, or if it would leave no administrator.
        """
        with self.database.transaction() as connection:
            _require_admin(connection, actor)
            user = _get(connection, user_id, lock=True)
            if user.status is UserStatus.DISABLED:
                raise UserError(f"{user.login} is already disabled", code="already_disabled")
            if user.is_admin:
                _keep_an_admin(connection)
            row = connection.execute(
                f"UPDATE users SET status = 'disabled' WHERE id = %s RETURNING {COLUMNS}",
                (user_id,),
            ).fetchone()
            end_sessions(connection, user_id)
            record_event(connection, user_id, UserAction.DISABLE, actor)
        return user_from_row(row)

    def set_role(self, user_id: int, role: Role, actor: int) -> User:
        """Raises UserError unless `actor` is an admin, or if it would leave no administrator."""
        with self.database.transaction() as connection:
            _require_admin(connection, actor)
            user = _get(connection, user_id, lock=True)
            if user.role is role:
                raise UserError(f"{user.login} is already {role}", code="role_unchanged")
            if user.is_admin:
                _keep_an_admin(connection)
            row = connection.execute(
                f"UPDATE users SET role = %s WHERE id = %s RETURNING {COLUMNS}",
                (role.value, user_id),
            ).fetchone()
            record_event(connection, user_id, UserAction.ROLE, actor, role=role)
        return user_from_row(row)

    def events(self, user_id: int) -> list[UserEvent]:
        """The history of a user, oldest first."""
        with self.database.transaction() as connection:
            rows = connection.execute(
                "SELECT user_id, action, at, actor_id, role FROM user_events"
                " WHERE user_id = %s ORDER BY at, id",
                (user_id,),
            ).fetchall()
        return [
            UserEvent(uid, UserAction(action), at, actor, Role(role) if role else None)
            for uid, action, at, actor, role in rows
        ]


def add_pending(connection: psycopg.Connection, login: str) -> User:
    """Add a user who waits for an administrator, in the caller's transaction."""
    _check_login(login)
    # One at a time: several at once would each count the users before the others.
    connection.execute("SELECT pg_advisory_xact_lock(hashtext('pending users'))")
    (waiting,) = connection.execute(
        "SELECT count(*) FROM users WHERE status = 'pending'"
    ).fetchone()
    if waiting >= MOST_PENDING:
        raise UserError(
            "Too many people are waiting for approval: ask an administrator to decide on them",
            code="too_many_pending",
        )
    try:
        # A savepoint, so a taken login leaves the caller's transaction usable.
        with connection.transaction():
            row = connection.execute(
                f"INSERT INTO users (login) VALUES (%s) RETURNING {COLUMNS}", (login,)
            ).fetchone()
    except psycopg.errors.UniqueViolation:
        raise UserError(f"The login {login!r} is taken", code="login_taken") from None
    user = user_from_row(row)
    record_event(connection, user.id, UserAction.SIGN_UP)
    return user


def _check_login(login: str) -> None:
    if not LOGIN.fullmatch(login):
        raise UserError(
            "A login is 1 to 64 lowercase letters, digits, dots, dashes and underscores,"
            " starting with a letter or a digit",
            code="login_invalid",
        )


def user_from_row(row: tuple) -> User:
    user_id, login, role, status, created_at, approved_by, approved_at = row
    return User(
        user_id, login, Role(role), UserStatus(status), created_at, approved_by, approved_at
    )


def _get(connection: psycopg.Connection, user_id: int, *, lock: bool = False) -> User:
    lock_clause = " FOR UPDATE" if lock else ""
    row = connection.execute(
        f"SELECT {COLUMNS} FROM users WHERE id = %s{lock_clause}", (user_id,)
    ).fetchone()
    if row is None:
        raise UserError(f"There is no user {user_id}", code="user_missing")
    return user_from_row(row)


def _require_admin(connection: psycopg.Connection, actor: int) -> None:
    row = connection.execute(
        f"SELECT {COLUMNS} FROM users WHERE id = %s FOR SHARE", (actor,)
    ).fetchone()
    if row is None or not user_from_row(row).is_admin:
        raise UserError("Only an approved administrator can do this", code="admin_only")


def _admin_count(connection: psycopg.Connection) -> int:
    row = connection.execute(
        "SELECT count(*) FROM users WHERE role = 'admin' AND status = 'approved'"
    ).fetchone()
    return row[0]


def _keep_an_admin(connection: psycopg.Connection) -> None:
    # Locks the administrators, so two of them cannot remove each other at the same time.
    rows = connection.execute(
        "SELECT id FROM users WHERE role = 'admin' AND status = 'approved' FOR UPDATE"
    ).fetchall()
    if len(rows) <= 1:
        raise UserError("This would leave no administrator", code="last_admin")


def record_event(
    connection: psycopg.Connection,
    user_id: int,
    action: UserAction,
    actor: int | None = None,
    *,
    role: Role | None = None,
) -> None:
    connection.execute(
        "INSERT INTO user_events (user_id, action, actor_id, role) VALUES (%s, %s, %s, %s)",
        (user_id, action.value, actor, role.value if role else None),
    )
