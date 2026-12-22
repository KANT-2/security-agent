from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import psycopg

from agent.results import Finding, ServerReport, Severity, SuppressedResult
from agent.scan.suppression import Suppression
from agent.scan.suppression_target import SuppressionTarget
from agent.servers import ServerError
from agent.storage import Database

# The longest a result can be hidden before someone has to decide on it again (2026-12-21).
MAX_SUPPRESSION = timedelta(days=90)

_COLUMNS = (
    "s.id, s.target_kind, s.target, s.reason,"
    " array(SELECT server FROM suppression_servers WHERE suppression_id = s.id ORDER BY server),"
    " s.created_by, s.created_at, s.expires_at, v.revoked_by, v.revoked_at, s.severity,"
    " s.lowered_from"
)
# Made after the server was registered under its name: an older one is about another server.
_COVERS = (
    "EXISTS (SELECT 1 FROM suppression_servers p JOIN servers g ON g.name = p.server"
    " WHERE p.suppression_id = s.id AND p.server = %s AND g.registered_at <= s.created_at)"
)
# What a row does: hide a result, or lower a severity. Each question below is about one of them,
# so nothing that is only lowered is ever hidden.
_HIDES = "s.action = 'suppress'"
_LOWERS = "s.action = 'downgrade'"


class SuppressionStore:
    """Suppressions made by administrators (AGT-04). They are kept after they end.

    Only an approved administrator suppresses or revokes, and never through the model (SEC-06).
    A suppression always has a reason and an expiry, and stops applying on its own once it has
    expired. Lowering a severity is kept beside them, as it is decided and ends the same way: it
    hides nothing, and changes only the severity shown and the order of lists (#39).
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
        return self._add(target_kind, target, reason, expires_at, servers, actor)

    def suppress_together(
        self,
        targets: Sequence[tuple[SuppressionTarget, str]],
        reason: str,
        expires_at: datetime,
        server: str,
        *,
        actor: int,
    ) -> int:
        """Hide several results on one server by one decision, with the rules of suppress.

        A package can have hundreds of vulnerabilities. Each is hidden by a row of its own, made at
        one moment, so one found later is told: nobody has seen it. Returns how many are hidden.
        """
        if expires_at > datetime.now(UTC) + MAX_SUPPRESSION:
            raise ValueError(f"A suppression lasts {MAX_SUPPRESSION.days} days at most")
        chosen = sorted(set(targets))
        if not chosen:
            raise ValueError("Choose at least one result to suppress")
        try:
            with self.database.transaction() as connection:
                _check_admin(connection, actor)
                registered = connection.execute(
                    "SELECT 1 FROM servers WHERE name = %s FOR SHARE", (server,)
                ).fetchone()
                if registered is None:
                    raise ServerError("No server is registered under that name")
                connection.execute(
                    "WITH made AS (INSERT INTO suppressions"
                    " (target_kind, target, action, reason, created_by, created_at, expires_at)"
                    " SELECT kind, target, 'suppress', %s, %s, statement_timestamp(), %s"
                    " FROM unnest(%s::text[], %s::text[]) AS t (kind, target) RETURNING id)"
                    " INSERT INTO suppression_servers (suppression_id, server)"
                    " SELECT id, %s FROM made",
                    (
                        reason,
                        actor,
                        expires_at,
                        [kind for kind, _ in chosen],
                        [target for _, target in chosen],
                        server,
                    ),
                )
        except psycopg.errors.CheckViolation:
            raise ValueError(
                "A suppression needs a target, a reason and an expiry in the future"
            ) from None
        return len(chosen)

    def lower(
        self,
        advisory_id: str,
        severity: Severity,
        lowered_from: Severity,
        reason: str,
        expires_at: datetime,
        servers: Sequence[str] | None = None,
        *,
        actor: int,
    ) -> Suppression:
        """Lower the severity of a vulnerability on the given servers, with the rules of suppress.

        `lowered_from` is the severity the administrator saw. Raises ValueError unless the new one
        is lower.
        """
        if severity.level >= lowered_from.level:
            raise ValueError("The new severity is not lower")
        kind = SuppressionTarget.ADVISORY
        return self._add(
            kind, advisory_id, reason, expires_at, servers, actor, severity, lowered_from
        )

    def _add(
        self,
        target_kind: SuppressionTarget,
        target: str,
        reason: str,
        expires_at: datetime,
        servers: Sequence[str] | None,
        actor: int,
        severity: Severity | None = None,
        lowered_from: Severity | None = None,
    ) -> Suppression:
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
                    " (target_kind, target, action, reason, created_by, expires_at, severity,"
                    " lowered_from) VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
                    (
                        target_kind,
                        target,
                        "suppress" if severity is None else "downgrade",
                        reason,
                        actor,
                        expires_at,
                        severity,
                        lowered_from,
                    ),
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
        """End a suppression, or the lowering of a severity, before its expiry. It stays in the record, and so does who ended it.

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

    def revoke_together(self, suppression_ids: Sequence[int], *, actor: int) -> int:
        """End several at once, such as those one decision made. Returns how many ended now: one
        that had ended before stays as it is."""
        with self.database.transaction() as connection:
            _check_admin(connection, actor)
            return connection.execute(
                "INSERT INTO suppression_revocations (suppression_id, revoked_by)"
                " SELECT id, %s FROM suppressions WHERE id = ANY(%s)"
                " AND expires_at > clock_timestamp()"
                " ON CONFLICT (suppression_id) DO NOTHING",
                (actor, list(suppression_ids)),
            ).rowcount

    def all(self) -> list[Suppression]:
        """Every suppression and lowering, newest first, ended ones included."""
        with self.database.transaction() as connection:
            return _read(connection, "true", ())

    def in_force(self) -> list[Suppression]:
        """The suppressions in force now, newest first, each with the servers it still covers.

        A server that was unregistered since, or registered again, is left out, and so is a
        suppression that covers none.
        """
        return self._in_force(_HIDES)

    def lowered(self) -> list[Suppression]:
        """The severities lowered now, newest first, as in_force tells what is hidden."""
        return self._in_force(_LOWERS)

    def _in_force(self, action: str) -> list[Suppression]:
        with self.database.transaction() as connection:
            covered: dict[int, list[str]] = {}
            for suppression_id, server in connection.execute(
                "SELECT p.suppression_id, p.server FROM suppression_servers p"
                " JOIN suppressions s ON s.id = p.suppression_id"
                " JOIN servers g ON g.name = p.server AND g.registered_at <= s.created_at"
                " WHERE s.expires_at > clock_timestamp() ORDER BY p.server"
            ).fetchall():
                covered.setdefault(suppression_id, []).append(server)
            made = _read(
                connection,
                f"{action} AND v.revoked_at IS NULL AND s.id = ANY(%s)",
                (list(covered),),
            )
        return [replace(each, servers=tuple(covered[each.id])) for each in made]

    def active_for(self, server: str, at: datetime | None = None) -> list[Suppression]:
        """The suppressions in force on a server at a time, by default now.

        One made before the server was registered under its name is about another server.
        """
        with self.database.transaction() as connection:
            return _read(
                connection,
                f"{_HIDES} AND v.revoked_at IS NULL"
                f" AND s.expires_at > coalesce(%s, clock_timestamp()) AND {_COVERS}",
                (at, server),
            )

    def with_lowered(self, report: ServerReport) -> ServerReport:
        """The report with the severities administrators lowered on its server now (AGT-04).

        No verdict changes and nothing is left out. Of several, the newest that applies counts.
        """
        if not any(finding.severity is not None for finding in report.findings):
            return report
        with self.database.transaction() as connection:
            made = _read(
                connection,
                f"{_LOWERS} AND v.revoked_at IS NULL AND s.expires_at > clock_timestamp()"
                f" AND {_COVERS}",
                (report.server,),
            )
        if not made:
            return report
        return replace(report, findings=tuple(_lowered(f, made) for f in report.findings))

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
                f" WHERE {_HIDES} AND v.revoked_at IS NULL AND s.expires_at > clock_timestamp()"
                f" AND {_COVERS}"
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
            return _read(connection, f"{_HIDES} AND {_COVERS}", (server,))


def _lowered(finding: Finding, made: Sequence[Suppression]) -> Finding:
    if finding.lowered_from is not None:
        return finding
    for lowering in made:
        if lowering.lowers(finding):
            return replace(finding, severity=lowering.severity, lowered_from=finding.severity)
    return finding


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
        Suppression(
            suppression_id,
            SuppressionTarget(kind),
            target,
            reason,
            tuple(servers),
            *rest,
            severity=Severity(severity) if severity else None,
            lowered_from=Severity(lowered_from) if lowered_from else None,
        )
        for suppression_id, kind, target, reason, servers, *rest, severity, lowered_from in rows
    ]
