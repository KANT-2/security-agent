from datetime import timedelta

from agent.storage import Database
from agent.users.login_outcome import LoginOutcome


class LoginAttemptLog:
    """Every attempt to sign in or set up, with how it ended (WEB-01).

    Only added. Failures for a login name lock it for a while, whether or not such a user exists,
    so guessing is slow and the lock does not tell which logins exist. A browser the user got in
    from before is counted apart from all others, so others cannot lock the user out of it
    (BrowserStore). Nothing secret is kept.
    """

    def __init__(self, database: Database) -> None:
        self.database = database

    def record(
        self,
        login: str | None,
        user_id: int | None,
        outcome: LoginOutcome,
        detail: str = "",
        browser: int | None = None,
    ) -> None:
        with self.database.transaction() as connection:
            connection.execute(
                "INSERT INTO login_attempts (login, user_id, outcome, detail, browser_id)"
                " VALUES (%s, %s, %s, %s, %s)",
                (login, user_id, outcome.value, detail, browser),
            )

    def failures(self, login: str, within: timedelta, browser: int | None = None) -> int:
        """Wrong attempts to sign in with the login in the last `within`, since it last got in.

        Only those from `browser`, or with None those from every browser not known. Wrong setup
        codes are left out: they are too long to guess, and lock nothing.
        """
        with self.database.transaction() as connection:
            (count,) = connection.execute(
                "SELECT count(*) FROM login_attempts WHERE login = %s AND outcome = 'wrong'"
                " AND browser_id IS NOT DISTINCT FROM %s AND detail NOT LIKE 'setup code%%'"
                " AND at > clock_timestamp() - %s"
                " AND at > coalesce((SELECT max(at) FROM login_attempts WHERE login = %s"
                " AND browser_id IS NOT DISTINCT FROM %s"
                " AND outcome IN ('signed in', 'set up')), '-infinity')",
                (login, browser, within, login, browser),
            ).fetchone()
        return count
