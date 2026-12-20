from datetime import timedelta

from agent.storage import Database
from agent.users.login_outcome import LoginOutcome


class LoginAttemptLog:
    """Every attempt to sign in or set up, with how it ended (WEB-01).

    Only added. Failures for a login name lock it for a while, whether or not such a user exists,
    so guessing is slow and the lock does not tell which logins exist. Nothing secret is kept.
    """

    def __init__(self, database: Database) -> None:
        self.database = database

    def record(
        self, login: str | None, user_id: int | None, outcome: LoginOutcome, detail: str = ""
    ) -> None:
        with self.database.transaction() as connection:
            connection.execute(
                "INSERT INTO login_attempts (login, user_id, outcome, detail)"
                " VALUES (%s, %s, %s, %s)",
                (login, user_id, outcome.value, detail),
            )

    def failures(self, login: str, within: timedelta) -> int:
        """Wrong attempts for the login in the last `within`, since it last got in."""
        with self.database.transaction() as connection:
            (count,) = connection.execute(
                "SELECT count(*) FROM login_attempts WHERE login = %s AND outcome = 'wrong'"
                " AND at > clock_timestamp() - %s"
                " AND at > coalesce((SELECT max(at) FROM login_attempts WHERE login = %s"
                " AND outcome IN ('signed in', 'set up')), '-infinity')",
                (login, within, login),
            ).fetchone()
        return count
