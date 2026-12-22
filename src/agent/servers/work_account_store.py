from pathlib import Path

import psycopg

from agent.servers.server_error import ServerError
from agent.servers.work_account import WorkAccount
from agent.storage import Database


class WorkAccountStore:
    """The work account of each server that has one (REM-01).

    A server without one runs no approved command. Every registration and removal is kept in
    work_account_events; removing the server removes its account.
    """

    def __init__(self, database: Database) -> None:
        self.database = database

    def add(self, account: WorkAccount, *, actor: int) -> None:
        """Raises ServerError if the server is not registered, has a work account, or scans with
        the same account: that one must stay without the rights to change anything (SRV-03)."""
        with self.database.transaction() as connection:
            row = connection.execute(
                "SELECT account FROM servers WHERE name = %s FOR SHARE", (account.server,)
            ).fetchone()
            if row is None:
                raise ServerError("No server is registered under that name", code="server_missing")
            if row[0] == account.user:
                raise ServerError(
                    "The work account must be another account than the scan account",
                    code="work_account_same",
                )
            try:
                connection.execute(
                    "INSERT INTO work_accounts (server, account, key_path, registered_by)"
                    " VALUES (%s, %s, %s, %s)",
                    (account.server, account.user, str(account.key_path), actor),
                )
            except psycopg.errors.UniqueViolation:
                raise ServerError(
                    f"{account.server} already has a work account", code="work_account_taken"
                ) from None
            _record(connection, account, "register", actor)

    def find(self, server: str) -> WorkAccount | None:
        with self.database.transaction() as connection:
            row = connection.execute(
                "SELECT server, account, key_path FROM work_accounts WHERE server = %s", (server,)
            ).fetchone()
        return None if row is None else _account(row)

    def get(self, server: str) -> WorkAccount:
        """Raises ServerError if the server has none."""
        account = self.find(server)
        if account is None:
            raise _missing()
        return account

    def remove(self, server: str, *, actor: int | None) -> WorkAccount:
        """Forget a server's work account and return it. Raises ServerError if it has none."""
        with self.database.transaction() as connection:
            row = connection.execute(
                "DELETE FROM work_accounts WHERE server = %s RETURNING server, account, key_path",
                (server,),
            ).fetchone()
            if row is None:
                raise _missing()
            account = _account(row)
            _record(connection, account, "remove", actor)
        return account


def _missing() -> ServerError:
    return ServerError("The server has no work account", code="work_account_missing")


def _account(row: tuple) -> WorkAccount:
    server, user, key_path = row
    return WorkAccount(server, user, Path(key_path))


def _record(
    connection: psycopg.Connection, account: WorkAccount, action: str, actor: int | None
) -> None:
    connection.execute(
        "INSERT INTO work_account_events (server, account, action, actor_id)"
        " VALUES (%s, %s, %s, %s)",
        (account.server, account.user, action, actor),
    )
