from pathlib import Path

import psycopg

from agent.servers.server import Server
from agent.servers.server_error import ServerError
from agent.storage import Database

COLUMNS = "name, address, account, key_path, host_key, port, library_roots"


class ServerStore:
    """The registered servers: the only ones the agent connects to (SEC-02).

    `actor` is the administrator who made a change, or None from the command line, where who ran
    it cannot be told. Every registration and removal is kept in server_events.
    """

    def __init__(self, database: Database) -> None:
        self.database = database

    def add(self, server: Server, *, actor: int | None = None) -> None:
        """Register a server. Raises ServerError if the name is taken or overlaps an address.

        Names and addresses are kept apart, in any case: no name is the address of a registered
        server, its own included, and no address is the name of one. The model is shown names in
        place of addresses (SEC-04), so a name that is an address would reach it, or be taken for
        another server when what was already redacted is redacted again.
        """
        with self.database.transaction() as connection:
            # Registrations wait for each other, so two cannot overlap unnoticed.
            connection.execute("LOCK TABLE servers IN SHARE ROW EXCLUSIVE MODE")
            overlap = connection.execute(
                "SELECT 1 FROM servers WHERE lower(address) = lower(%s) OR lower(name) = lower(%s)",
                (server.name, server.address),
            ).fetchone()
            if overlap is not None or server.name.lower() == server.address.lower():
                # Neither is echoed: either may be an address (SEC-04).
                raise ServerError(
                    "A server name cannot be the address of a registered server, nor an address"
                    " the name of one",
                    code="server_name_is_address",
                )
            try:
                connection.execute(
                    f"INSERT INTO servers ({COLUMNS}, registered_by)"
                    " VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
                    (
                        server.name,
                        server.address,
                        server.user,
                        str(server.key_path),
                        server.host_key,
                        server.port,
                        list(server.library_roots),
                        actor,
                    ),
                )
            except psycopg.errors.UniqueViolation:
                raise ServerError(
                    f"The name {server.name!r} is already registered", code="server_name_taken"
                ) from None
            except psycopg.errors.CheckViolation:
                raise ServerError(
                    "A server name is letters, digits, dots, dashes and underscores, and a port"
                    " is 1 to 65535",
                    code="server_invalid",
                ) from None
            _record(connection, server.name, "register", actor)

    def get(self, name: str) -> Server:
        """Return a registered server. Raises ServerError for any other name or address (SEC-02)."""
        with self.database.transaction() as connection:
            row = connection.execute(
                f"SELECT {COLUMNS} FROM servers WHERE name = %s", (name,)
            ).fetchone()
        if row is None:
            # The text is not echoed: it may be an address the user typed (SEC-04).
            raise ServerError("No server is registered under that name", code="server_missing")
        return _server(row)

    def all(self) -> list[Server]:
        """Return all registered servers, ordered by name."""
        with self.database.transaction() as connection:
            rows = connection.execute(f"SELECT {COLUMNS} FROM servers ORDER BY name").fetchall()
        return [_server(row) for row in rows]

    def remove(self, name: str, *, actor: int | None = None) -> None:
        """Unregister a server. Raises ServerError if it is not registered."""
        with self.database.transaction() as connection:
            row = connection.execute(
                "DELETE FROM servers WHERE name = %s RETURNING name", (name,)
            ).fetchone()
            if row is None:
                raise ServerError("No server is registered under that name", code="server_missing")
            _record(connection, name, "remove", actor)


def _server(row: tuple) -> Server:
    name, address, account, key_path, host_key, port, library_roots = row
    return Server(name, address, account, Path(key_path), host_key, port, tuple(library_roots))


def _record(connection: psycopg.Connection, server: str, action: str, actor: int | None) -> None:
    connection.execute(
        "INSERT INTO server_events (server, action, actor_id) VALUES (%s, %s, %s)",
        (server, action, actor),
    )
