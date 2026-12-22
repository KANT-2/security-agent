from datetime import timedelta

import psycopg

from agent.remediation.command_text import check_command
from agent.remediation.remediation_error import RemediationError
from agent.remediation.work_command import WorkCommand
from agent.remediation.work_command_state import WorkCommandState
from agent.storage import Database, storable_text

# A command nobody approved for this long can no longer run: the server may have changed since.
VALID_FOR = timedelta(minutes=30)
MOST_LISTED = 100

# Whether a command may still be approved: recent, and proposed for the server and the work
# account as they are registered now, so nothing approved reaches another server or account.
_USABLE = """
    c.proposed_at > now() - %(valid)s AND EXISTS (
        SELECT FROM servers s JOIN work_accounts w ON w.server = s.name
        WHERE s.name = c.server AND w.account = c.account
          AND s.registered_at <= c.proposed_at AND w.registered_at <= c.proposed_at
    )
"""

_SELECT = f"""
    SELECT c.id, c.server, c.account, c.command, c.reason, c.proposed_at,
           CASE
               WHEN d.decision = 'deny' THEN 'denied'
               WHEN e.exit_code IS NOT NULL THEN 'finished'
               WHEN e.command_id IS NOT NULL THEN 'unknown'
               WHEN d.decision = 'run' THEN 'running'
               WHEN {_USABLE} THEN 'waiting'
               ELSE 'expired'
           END,
           d.decided_by, d.decided_at, e.exit_code, e.ended_at, c.thread_id IS NULL
    FROM work_commands c
    LEFT JOIN work_command_decisions d
        ON d.command_id = c.id AND d.proposed_at = c.proposed_at
    LEFT JOIN work_command_ends e ON e.command_id = c.id AND e.proposed_at = c.proposed_at
"""


class WorkCommandStore:
    """The commands proposed for servers, who decided on each, and how each ended (REM-01).

    Everything is only ever added. A command is decided once: running it is a decision, recorded
    before it starts, so nothing approved can run twice.
    """

    def __init__(self, database: Database, valid_for: timedelta = VALID_FOR) -> None:
        self.database = database
        self.valid_for = valid_for

    def propose(
        self,
        server: str,
        command: str,
        reason: str,
        *,
        thread_id: str | None = None,
        tool_call_id: str | None = None,
    ) -> WorkCommand:
        """Keep a command for an administrator to decide on. Nothing runs.

        `tool_call_id` names the call of a conversation that proposed it. A call that runs again,
        as it does after the administrator is done, gets the command it proposed before.

        Raises RemediationError if the server has no work account, or an administrator could not
        see the whole command.
        """
        check_command(command)
        with self.database.transaction() as connection:
            if tool_call_id is not None:
                before = connection.execute(
                    "SELECT id FROM work_commands WHERE server = %s AND thread_id = %s"
                    " AND tool_call_id = %s AND command = %s",
                    (server, thread_id, tool_call_id, command),
                ).fetchone()
                if before is not None:
                    return self._read(connection, before[0])
            row = connection.execute(
                "INSERT INTO work_commands"
                " (server, account, command, reason, thread_id, tool_call_id)"
                " SELECT server, account, %s, %s, %s, %s FROM work_accounts WHERE server = %s"
                " RETURNING id",
                (command, storable_text(reason), thread_id, tool_call_id, server),
            ).fetchone()
        if row is None:
            raise RemediationError("The server has no work account", code="work_account_missing")
        return self.get(row[0])

    def get(self, command_id: int) -> WorkCommand:
        """Raises RemediationError if there is no such command."""
        with self.database.transaction() as connection:
            return self._read(connection, command_id)

    def _read(self, connection: psycopg.Connection, command_id: int) -> WorkCommand:
        row = connection.execute(
            f"{_SELECT} WHERE c.id = %(id)s", {"id": command_id, "valid": self.valid_for}
        ).fetchone()
        if row is None:
            raise RemediationError("There is no such command", code="command_missing")
        return _command(row)

    def of_server(self, server: str) -> list[WorkCommand]:
        """The latest commands proposed for a server, newest first."""
        with self.database.transaction() as connection:
            rows = connection.execute(
                f"{_SELECT} WHERE c.server = %(server)s ORDER BY c.id DESC LIMIT %(most)s",
                {"server": server, "most": MOST_LISTED, "valid": self.valid_for},
            ).fetchall()
        return [_command(row) for row in rows]

    def start(self, command_id: int, *, actor: int) -> None:
        """Record that `actor` approved the command, which spends it. Run it only after this.

        Raises RemediationError if it was decided on before, can no longer run, or `actor` is not
        an administrator now.
        """
        self._decide(command_id, "run", actor, f"AND {_USABLE}")

    def deny(self, command_id: int, *, actor: int) -> None:
        """Raises RemediationError if it was decided on before."""
        self._decide(command_id, "deny", actor, "")

    def end(self, command_id: int, exit_code: int | None) -> None:
        """Record how a started command ended; None if that could not be seen."""
        with self.database.transaction() as connection:
            connection.execute(
                "INSERT INTO work_command_ends (command_id, proposed_at, exit_code)"
                " SELECT command_id, proposed_at, %s FROM work_command_decisions"
                " WHERE command_id = %s AND decision = 'run'",
                (exit_code, command_id),
            )

    def _decide(self, command_id: int, decision: str, actor: int, condition: str) -> None:
        try:
            with self.database.transaction() as connection:
                row = connection.execute(
                    "INSERT INTO work_command_decisions"
                    " (command_id, proposed_at, decision, decided_by)"
                    " SELECT c.id, c.proposed_at, %(decision)s, u.id"
                    " FROM work_commands c, users u"
                    " WHERE c.id = %(id)s AND u.id = %(actor)s AND u.role = 'admin'"
                    f" AND u.status = 'approved' {condition} RETURNING command_id",
                    {
                        "id": command_id,
                        "actor": actor,
                        "decision": decision,
                        "valid": self.valid_for,
                    },
                ).fetchone()
        except psycopg.errors.UniqueViolation:
            raise _decided() from None
        if row is None:
            waiting = (WorkCommandState.WAITING, WorkCommandState.EXPIRED)
            if self.get(command_id).state not in waiting:
                raise _decided()
            raise RemediationError(
                "The command can no longer be decided on: have it proposed again",
                code="command_expired",
            )


def _decided() -> RemediationError:
    return RemediationError("The command was decided on before", code="command_decided")


def _command(row: tuple) -> WorkCommand:
    head, state, rest = row[:6], WorkCommandState(row[6]), row[7:]
    return WorkCommand(*head, state, *rest)
