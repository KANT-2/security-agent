import hashlib
import secrets
from datetime import timedelta

import psycopg

from agent.storage import Database
from agent.users.user import User
from agent.users.user_error import UserError
from agent.users.user_status import UserStatus
from agent.users.user_store import COLUMNS, user_from_row


class SessionStore:
    """Signed-in sessions of the web page (#68).

    Only the SHA-256 of each token is stored, so the table alone does not let anyone sign in. A
    session works only while its user is approved: disabling a user ends their sessions at once.
    Checking who the user is happens before `start`, and how is undecided (WEB-01).
    """

    def __init__(self, database: Database, lifetime: timedelta = timedelta(hours=12)) -> None:
        self.database = database
        self.lifetime = lifetime

    def start(self, user_id: int) -> str:
        """Return the token of a new session. Raises UserError unless the user is approved.

        The token is a secret: hand it to the browser and never log it.
        """
        token = secrets.token_urlsafe(32)
        with self.database.transaction() as connection:
            row = connection.execute(
                f"SELECT {COLUMNS} FROM users WHERE id = %s FOR SHARE", (user_id,)
            ).fetchone()
            if row is None or user_from_row(row).status is not UserStatus.APPROVED:
                raise UserError("Only approved users can sign in", code="not_signed_in")
            connection.execute(
                "INSERT INTO user_sessions (user_id, token_hash, expires_at)"
                " VALUES (%s, %s, now() + %s)",
                (user_id, _hash(token), self.lifetime),
            )
        return token

    def user(self, token: str) -> User:
        """Return who a token belongs to.

        Raises UserError, with the same message whatever the cause, if the token is unknown,
        expired or ended, or its user is no longer approved.
        """
        with self.database.transaction() as connection:
            row = connection.execute(
                f"SELECT {', '.join('u.' + c for c in COLUMNS.split(', '))}"
                " FROM user_sessions s JOIN users u ON u.id = s.user_id"
                " WHERE s.token_hash = %s AND s.revoked_at IS NULL AND s.expires_at > now()"
                " AND u.status = 'approved'",
                (_hash(token),),
            ).fetchone()
        if row is None:
            raise UserError("Not signed in", code="not_signed_in")
        return user_from_row(row)

    def end(self, token: str) -> None:
        """Sign out. Ending an unknown or ended session does nothing."""
        with self.database.transaction() as connection:
            connection.execute(
                "UPDATE user_sessions SET revoked_at = now()"
                " WHERE token_hash = %s AND revoked_at IS NULL",
                (_hash(token),),
            )

    def end_all(self, user_id: int) -> None:
        """Sign a user out everywhere."""
        with self.database.transaction() as connection:
            end_sessions(connection, user_id)


def end_sessions(connection: psycopg.Connection, user_id: int) -> None:
    """Sign a user out everywhere, in the caller's transaction."""
    connection.execute(
        "UPDATE user_sessions SET revoked_at = now() WHERE user_id = %s AND revoked_at IS NULL",
        (user_id,),
    )


def _hash(token: str) -> bytes:
    return hashlib.sha256(token.encode()).digest()
