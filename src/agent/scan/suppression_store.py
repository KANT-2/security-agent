from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import psycopg

from agent.results import SuppressedResult
from agent.scan.suppression import Suppression
from agent.scan.suppression_target import SuppressionTarget
from agent.servers import ServerError
from agent.storage import Database

# The longest a result can be hidden before someone has to decide on it again (2026-12-21).
MAX_SUPPRESSION = timedelta(days=90)

_COLUMNS = (
    "s.id, s.target_kind, s.target, s.reason,"
    " array(SELECT server FROM suppression_servers WHERE suppression_id = s.id ORDER BY server),"
    " s.created_by, s.created_at, s.expires_at, v.revoked_by, v.revoked_at"
)
# Made after the server was registered under its name: an older one is about another server.
_COVERS = (
    "EXISTS (SELECT 1 FROM suppression_servers p JOIN servers g ON g.name = p.server"
    " WHERE p.suppression_id = s.id AND p.server = %s AND g.registered_at <= s.created_at)"
)


class SuppressionStore:
    """Suppressions made by administrators (AGT-04). They are kept after they end.

    Only an approved administrator suppresses or revokes, and never through the model (SEC-06).
    A suppression always has a reason and an expiry, and stops applying on its own once it has
    expired. Lowering a severity waits for severities to exist.
    """

    def __init__(self, database: Database) -> None:
        self.database = database

    def suppress(
        self,
        target_kind: SuppressionTarget,
        target: str,
        reason: str,
        expires_at: datetime,
        servers: Sequence[str] | None = None,
        *,
        actor: int,
    ) -> Suppression:
        """Hide a result on the given servers, or on every server registered now if None.

        Raises ValueError without a target, a reason, a server or an expiry within
        MAX_SUPPRESSION from now.
        """
        if expires_at > datetime.now(UTC) + MAX_SUPPRESSION:
            raise ValueError(f"A suppression lasts {MAX_SUPPRESSION.days} days at most")
        try:
            with self.database.transaction() as connection:
                _check_admin(connection, actor)
                registered = [
                    name
                    for (name,) in connection.execute(
                        "SELECT name FROM servers ORDER BY name FOR SHARE"
                    ).fetchall()
                ]
                chosen = registered if servers is None else sorted(set(servers))
                if not chosen:
                    raise ValueError("Choose at least one server to suppress on")
                if any(name not in registered for name in chosen):
                    raise ServerError("No server is registered under that name")
                (suppression_id,) = connection.execute(
                    "INSERT INTO suppressions"
                    " (target_kind, target, action, reason, created_by, expires_at)"
                    " VALUES (%s, %s, 'suppress', %s, %s, %s) RETURNING id",
                    (target_kind, target, reason, actor, expires_at),
                ).fetchone()
                with connection.cursor() as cursor:
                    cursor.executemany(
                        "INSERT INTO suppression_servers (suppression_id, server) VALUES (%s, %s)",
                        [(suppression_id, name) for name in chosen],
                    )
                return _read(connection, "s.id = %s", (suppression_id,))[0]
        except psycopg.errors.CheckViolation:
            raise ValueError(
                "A suppression needs a target, a reason and an expiry in the future"
            ) from None

    def revoke(self, suppression_id: int, *, actor: int) -> None:
        """End a suppression before its expiry. It stays in the record, and so does who ended it.

        Raises LookupError if there is none by that id, or if it has ended.
        """
        with self.database.transaction() as connection:
            _check_admin(connection, actor)
            row = connection.execute(
                "INSERT INTO suppression_revocations (suppression_id, revoked_by)"
                " SELECT id, %s FROM suppressions WHERE id = %s"
                " AND expires_at > clock_timestamp()"
                " ON CONFLICT (suppression_id) DO NOTHING RETURNING suppression_id",
                (actor, suppression_id),
            ).fetchone()
            if row is None:
                raise LookupError("No such suppression in force")

    def all(self) -> list[Suppression]:
        """Every suppression, newest first, ended ones included."""
        with self.database.transaction() as connection:
            return _read(connection, "true", ())

    def in_force(self) -> list[Suppression]:
        """The suppressions in force now, newest first, each with the servers it still covers.

        A server that was unregistered since, or registered again, is left out, and so is a
        suppression that covers none.
        """
        with self.database.transaction() as connection:
            covered: dict[int, list[str]] = {}
            for suppression_id, server in connection.execute(
                "SELECT p.suppression_id, p.server FROM suppression_servers p"
                " JOIN suppressions s ON s.id = p.suppression_id"
                " JOIN servers g ON g.name = p.server AND g.registered_at <= s.created_at"
                " WHERE s.expires_at > clock_timestamp() ORDER BY p.server"
            ).fetchall():
                covered.setdefault(suppression_id, []).append(server)
            made = _read(connection, "v.revoked_at IS NULL AND s.id = ANY(%s)", (list(covered),))
        return [replace(each, servers=tuple(covered[each.id])) for each in made]

    def active_for(self, server: str, at: datetime | None = None) -> list[Suppression]:
        """The suppressions in force on a server at a time, by default now.

        One made before the server was registered under its name is about another server.
        """
        with self.database.transaction() as connection:
            return _read(
                connection,
                f"v.revoked_at IS NULL AND s.expires_at > coalesce(%s, clock_timestamp()) AND {_COVERS}",
                (at, server),
            )

    def notes_for(self, server: str) -> list[SuppressedResult]:
        """What is suppressed on a server now, for its reports: until when, why and by whom.

        Of several suppressions of one result, the one that ends last.
        """
        with self.database.transaction() as connection:
            rows = connection.execute(
                "SELECT DISTINCT ON (s.target_kind, s.target)"
                " s.target_kind, s.target, s.expires_at, s.reason, u.login"
                " FROM suppressions s JOIN users u ON u.id = s.created_by"
                " LEFT JOIN suppression_revocations v ON v.suppression_id = s.id"
                f" WHERE v.revoked_at IS NULL AND s.expires_at > clock_timestamp() AND {_COVERS}"
                " ORDER BY s.target_kind, s.target, s.expires_at DESC, s.id DESC",
                (server,),
            ).fetchall()
        return [SuppressedResult(*row) for row in rows]

    def for_server(self, server: str) -> list[Suppression]:
        """Every suppression made for a server as it is registered now, ended ones included.

        Whether each is in force, and when it ended, tells which results to hide and which to
        report again because their suppression has just ended (AGT-04).
        """
        with self.database.transaction() as connection:
            return _read(connection, _COVERS, (server,))


def _check_admin(connection: psycopg.Connection, actor: int) -> None:
    row = connection.execute(
        "SELECT 1 FROM users WHERE id = %s AND role = 'admin' AND status = 'approved'", (actor,)
    ).fetchone()
    if row is None:
        raise PermissionError("Only an approved administrator can change suppressions")


def _read(connection: psycopg.Connection, where: str, parameters: tuple) -> list[Suppression]:
    rows = connection.execute(
        f"SELECT {_COLUMNS} FROM suppressions s"
        f" LEFT JOIN suppression_revocations v ON v.suppression_id = s.id WHERE {where}"
        " ORDER BY s.created_at DESC, s.id DESC",
        parameters,
    ).fetchall()
    return [
        Suppression(suppression_id, SuppressionTarget(kind), target, reason, tuple(servers), *rest)
        for suppression_id, kind, target, reason, servers, *rest in rows
    ]
