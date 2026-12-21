import hashlib
import hmac
from collections.abc import Sequence
from datetime import timedelta

import psycopg

from agent.storage import Database
from agent.users.credential import Credential
from agent.users.end_sessions import end_sessions
from agent.users.login_outcome import LoginOutcome
from agent.users.sign_in_error import SignInError
from agent.users.user import User
from agent.users.user_action import UserAction
from agent.users.user_store import add_pending, record_event

CURRENT = """
    SELECT id, user_id, password_hash, otp_secret FROM user_credentials
    WHERE user_id = %s ORDER BY id DESC LIMIT 1
"""


class CredentialStore:
    """What users sign in with, and the codes that let them in without it (WEB-01).

    Rows are only added: a user's latest credential is in force, and its recovery codes with it.
    Recovery codes and setup codes are kept as SHA-256 hashes: they are long random strings, so a
    fast hash is enough. Codes are given to the caller once and never stored or logged in clear.
    """

    def __init__(self, database: Database) -> None:
        self.database = database

    def holders(self) -> set[int]:
        """The users who have set a password and an authenticator app, so they can sign in."""
        with self.database.transaction() as connection:
            rows = connection.execute("SELECT DISTINCT user_id FROM user_credentials").fetchall()
        return {user_id for (user_id,) in rows}

    def current(self, user_id: int) -> Credential | None:
        with self.database.transaction() as connection:
            row = connection.execute(CURRENT, (user_id,)).fetchone()
        return Credential(*row) if row else None

    def sign_up(
        self,
        login: str,
        password_hash: str,
        otp_secret: bytes,
        recovery_codes: Sequence[str],
        step: int,
    ) -> User:
        """Add a user who waits for approval, with their credential. Raises UserError if the
        login is taken or too many wait for approval. The step of the code that confirmed the app is spent."""
        with self.database.transaction() as connection:
            user = add_pending(connection, login)
            credential = _add(connection, user.id, password_hash, otp_secret, "sign up")
            _add_recovery_codes(connection, credential, recovery_codes)
            _spend_step(connection, credential, step)
        return user

    def replace(
        self,
        user_id: int,
        setup_code_id: int,
        password_hash: str,
        otp_secret: bytes,
        recovery_codes: Sequence[str],
        step: int,
    ) -> None:
        """Put a new credential in force with a setup code, which is spent. The user is signed
        out everywhere, and the old recovery codes stop working.

        Raises SignInError if the code was spent meanwhile.
        """
        with self.database.transaction() as connection:
            if not _spend_once(connection, "user_setup_code_uses", setup_code_id):
                raise SignInError(LoginOutcome.WRONG)
            credential = _add(connection, user_id, password_hash, otp_secret, "setup code")
            _add_recovery_codes(connection, credential, recovery_codes)
            _spend_step(connection, credential, step)
            end_sessions(connection, user_id)

    def spend_step(self, credential_id: int, step: int) -> bool:
        """Take a TOTP step for this credential. False if it, or a later one, was taken."""
        with self.database.transaction() as connection:
            return _spend_step(connection, credential_id, step)

    def spend_recovery_code(self, credential_id: int, code: str) -> bool:
        """Use one of the credential's recovery codes. False if none matches or it was used."""
        with self.database.transaction() as connection:
            rows = connection.execute(
                "SELECT c.id, c.code_hash FROM user_recovery_codes c"
                " WHERE c.credential_id = %s"
                " AND NOT EXISTS (SELECT FROM user_recovery_code_uses u WHERE u.code_id = c.id)",
                (credential_id,),
            ).fetchall()
            wanted = code_hash(code)
            for code_id, stored in rows:
                if hmac.compare_digest(bytes(stored), wanted):
                    return _spend_once(connection, "user_recovery_code_uses", code_id)
        return False

    def recovery_codes_left(self, credential_id: int) -> int:
        with self.database.transaction() as connection:
            (left,) = connection.execute(
                "SELECT count(*) FROM user_recovery_codes c WHERE c.credential_id = %s"
                " AND NOT EXISTS (SELECT FROM user_recovery_code_uses u WHERE u.code_id = c.id)",
                (credential_id,),
            ).fetchone()
        return left

    def add_setup_code(
        self, user_id: int, code: str, actor: int | None, lifetime: timedelta
    ) -> None:
        """Keep a setup code for the user. It replaces any earlier one not yet used.

        `actor` is the administrator who made it, or None for the command line.
        """
        with self.database.transaction() as connection:
            connection.execute(
                "INSERT INTO user_setup_codes (user_id, code_hash, created_by, expires_at)"
                " VALUES (%s, %s, %s, clock_timestamp() + %s)",
                (user_id, code_hash(code), actor, lifetime),
            )
            record_event(connection, user_id, UserAction.SETUP_CODE, actor)

    def setup_code(self, user_id: int, code: str) -> int | None:
        """The id of the user's setup code if `code` is it, still good and unused, else None."""
        with self.database.transaction() as connection:
            row = connection.execute(
                "SELECT s.id, s.code_hash FROM user_setup_codes s WHERE s.user_id = %s"
                " AND s.expires_at > clock_timestamp()"
                " AND NOT EXISTS (SELECT FROM user_setup_code_uses u WHERE u.code_id = s.id)"
                " AND s.id = (SELECT max(id) FROM user_setup_codes WHERE user_id = %s)",
                (user_id, user_id),
            ).fetchone()
        if row is None or not hmac.compare_digest(bytes(row[1]), code_hash(code)):
            return None
        return row[0]


def code_hash(code: str) -> bytes:
    """The hash kept of a recovery or setup code. Case and dashes do not matter."""
    plain = code.replace("-", "").replace(" ", "").upper()
    return hashlib.sha256(plain.encode("utf-8", "surrogatepass")).digest()


def _add(
    connection: psycopg.Connection, user_id: int, password_hash: str, otp_secret: bytes, via: str
) -> int:
    (credential,) = connection.execute(
        "INSERT INTO user_credentials (user_id, password_hash, otp_secret, via)"
        " VALUES (%s, %s, %s, %s) RETURNING id",
        (user_id, password_hash, otp_secret, via),
    ).fetchone()
    return credential


def _add_recovery_codes(
    connection: psycopg.Connection, credential: int, codes: Sequence[str]
) -> None:
    with connection.cursor() as cursor:
        cursor.executemany(
            "INSERT INTO user_recovery_codes (credential_id, code_hash) VALUES (%s, %s)",
            [(credential, code_hash(code)) for code in codes],
        )


def _spend_step(connection: psycopg.Connection, credential: int, step: int) -> bool:
    row = connection.execute(
        "INSERT INTO user_otp_steps (credential_id, step) VALUES (%s, %s)"
        " ON CONFLICT (credential_id) DO UPDATE SET step = EXCLUDED.step"
        " WHERE user_otp_steps.step < EXCLUDED.step RETURNING step",
        (credential, step),
    ).fetchone()
    return row is not None


def _spend_once(connection: psycopg.Connection, table: str, code_id: int) -> bool:
    row = connection.execute(
        f"INSERT INTO {table} (code_id) VALUES (%s) ON CONFLICT DO NOTHING RETURNING code_id",
        (code_id,),
    ).fetchone()
    return row is not None
