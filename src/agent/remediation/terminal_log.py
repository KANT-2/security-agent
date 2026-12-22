from uuid import UUID

from agent.remediation.terminal_end import TerminalEnd
from agent.servers import WorkAccount
from agent.storage import Database

# An administrator now, and the work account as it is registered now.
_ALLOWED = """
    FROM users u, work_accounts w
    WHERE u.id = %(actor)s AND u.role = 'admin' AND u.status = 'approved'
      AND w.server = %(server)s AND w.account = %(account)s AND w.key_path = %(key)s
"""


class TerminalLog:
    """Who opened a shell on which server, when, and when it ended (REM-02).

    Nothing typed or printed is kept: it may hold passwords and what files say. A shell without
    an end is one the web server did not see end, as when it was stopped.
    """

    def __init__(self, database: Database) -> None:
        self.database = database

    def allowed(self, account: WorkAccount, *, actor: int) -> bool:
        """Whether `actor` is an administrator and the server still has this work account."""
        with self.database.transaction() as connection:
            row = connection.execute(f"SELECT 1 {_ALLOWED}", _values(account, actor)).fetchone()
        return row is not None

    def opened(self, terminal: UUID, account: WorkAccount, *, actor: int) -> bool:
        """Record that `actor` opens a shell. False, and no record, if they are not allowed."""
        with self.database.transaction() as connection:
            row = connection.execute(
                "INSERT INTO work_terminal_events (terminal, server, account, action, actor_id)"
                f" SELECT %(terminal)s, w.server, w.account, 'open', u.id {_ALLOWED} RETURNING id",
                {**_values(account, actor), "terminal": terminal},
            ).fetchone()
        return row is not None

    def ended(self, terminal: UUID, account: WorkAccount, end: TerminalEnd, *, actor: int) -> None:
        with self.database.transaction() as connection:
            connection.execute(
                "INSERT INTO work_terminal_events"
                " (terminal, server, account, action, reason, actor_id)"
                " VALUES (%s, %s, %s, 'close', %s, %s)",
                (terminal, account.server, account.user, end.value, actor),
            )


def _values(account: WorkAccount, actor: int) -> dict[str, object]:
    return {
        "actor": actor,
        "server": account.server,
        "account": account.user,
        "key": str(account.key_path),
    }
