import hashlib
import secrets
from datetime import timedelta

from agent.storage import Database


class BrowserStore:
    """The browsers each user got in from, so that others cannot lock them out there (WEB-01).

    Whoever knows a login name can fail to sign in with it. Failures lock a browser that got in
    before apart from all others, so theirs do not count here. Knowing a browser lets nobody in:
    the password and the code are still needed, and its own failures lock it as well. A browser is
    known for one credential, so a new password and app, set with a setup code, forgets the others.
    Only the SHA-256 of each token is stored, and rows are only added.
    """

    def __init__(self, database: Database, lifetime: timedelta = timedelta(days=90)) -> None:
        self.database = database
        self.lifetime = lifetime

    def remember(self, credential_id: int) -> str:
        """Return the token for a browser that just got in. Hand it to the browser only."""
        token = secrets.token_urlsafe(32)
        with self.database.transaction() as connection:
            connection.execute(
                "INSERT INTO user_browsers (credential_id, token_hash, expires_at)"
                " VALUES (%s, %s, clock_timestamp() + %s)",
                (credential_id, _hash(token), self.lifetime),
            )
        return token

    def find(self, token: str, credential_id: int) -> int | None:
        """The id of the browser with this token if it got in with this credential, else None."""
        with self.database.transaction() as connection:
            row = connection.execute(
                "SELECT id FROM user_browsers WHERE token_hash = %s AND credential_id = %s"
                " AND expires_at > clock_timestamp()",
                (_hash(token), credential_id),
            ).fetchone()
        return row[0] if row else None


def _hash(token: str) -> bytes:
    return hashlib.sha256(token.encode("utf-8", "surrogatepass")).digest()
