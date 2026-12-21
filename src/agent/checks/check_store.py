import re
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import replace
from datetime import datetime
from typing import Any

import psycopg
from psycopg.types.json import Jsonb

from agent.checks.activation import Activation
from agent.checks.activation_state import ActivationState
from agent.checks.advisory_ids import advisory_ids
from agent.checks.author import Author
from agent.checks.check import Check
from agent.checks.check_error import CheckError
from agent.checks.check_example import EXAMPLE_SERVER, CheckExample
from agent.checks.check_in_use import CheckInUse
from agent.checks.check_trial import CheckTrial
from agent.checks.waiting_draft import WaitingDraft
from agent.packages import Inventory, Package
from agent.results import CheckResult, Status, Unknown, UnknownReason
from agent.snapshots import Snapshot
from agent.storage import Database

_NO_VERSION = "No such version of the check"
# What _check reads, in its order.
_COLUMNS = "c.name, c.source, c.author, c.version, c.advisories"
# The model chooses the names, and people decide by them: no spaces to form a sentence with, and
# no letters that look like others (SRV-04).
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", re.ASCII)
# A server's rows count only if made after it was registered under its name: older ones are left
# from another server of that name (#38).
_REGISTERED = "JOIN servers g ON g.name = s.server AND g.registered_at <= s.created_at"
# Whether the version of `a` is neither active, and so approved before, nor tried by an
# administrator on a server that is still registered. A run by code is not one (2026-12-21).
_UNTRIED = (
    "a.state <> 'active' AND NOT EXISTS (SELECT 1 FROM check_trials s"
    f" {_REGISTERED} WHERE s.name = a.name AND s.version = a.version AND NOT s.by_code)"
)


class CheckStore:
    """Every version of every check, and where the model's versions are active (SRV-04, AGT-04).

    Versions are never changed. Only administrators activate, dismiss or deactivate them. On each
    server the newest active version of a check is the one used: activating a newer version
    replaces an older one where it applies, and the older one stays in use elsewhere. A draft is
    activated only once an administrator saw its verdict on a server. A version by an administrator
    needs no activation and applies on every server, later ones included. Every change of an
    activation is recorded with who made it (#57).
    """

    def __init__(self, database: Database) -> None:
        self.database = database

    def save(
        self,
        check: Check,
        examples: Sequence[CheckExample] = (),
        *,
        actor: int | None = None,
    ) -> Check:
        """Save a new version with the examples it was verified on, and return it with its number.

        Earlier versions stay as they are. The caller verifies the check first (AGT-04); the
        examples are kept for the administrator to see before activating (SRV-04). A version by
        the model starts as a draft, and one by an administrator is active on all servers. `actor`
        is the user who had it written, if any. Raises CheckError if the name is not one a check
        can have or belongs to a check by another author, one of its advisories is not an id, or a
        version by the model has no examples.
        """
        if not _NAME.fullmatch(check.name):
            raise CheckError(
                "A check's name has 1 to 64 letters a to z, digits, dots, hyphens and underscores,"
                " and starts with a letter or digit"
            )
        if check.author is Author.MODEL and not examples:
            raise CheckError("A check written by the model needs examples it was verified on")
        advisories = advisory_ids(check.advisories)
        with self.database.transaction() as connection:
            # Two saves of one name at once would both pick the same next version.
            connection.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (check.name,))
            authors, latest = connection.execute(
                "SELECT array_agg(DISTINCT author), coalesce(max(version), 0)"
                " FROM checks WHERE name = %s",
                (check.name,),
            ).fetchone()
            if authors and authors != [check.author.value]:
                raise CheckError(f"{check.name!r} is a check by another author")
            saved = Check(check.name, check.source, check.author, latest + 1, advisories)
            connection.execute(
                "INSERT INTO checks (name, version, source, author, created_by, advisories)"
                " VALUES (%s, %s, %s, %s, %s, %s)",
                (saved.name, saved.version, saved.source, saved.author, actor, list(advisories)),
            )
            with connection.cursor() as cursor:
                cursor.executemany(
                    "INSERT INTO check_examples (name, version, seq, expected, snapshot)"
                    " VALUES (%s, %s, %s, %s, %s)",
                    [
                        (saved.name, saved.version, seq, e.expected, Jsonb(_snapshot(e)))
                        for seq, e in enumerate(examples)
                    ],
                )
            if saved.author is Author.MODEL:
                connection.execute(
                    "INSERT INTO check_activations (name, version, state) VALUES (%s, %s, 'draft')",
                    (saved.name, saved.version),
                )
        return saved

    def get(self, name: str, version: int | None = None) -> Check:
        """Return a version, or the latest one. Raises CheckError if there is none."""
        with self.database.transaction() as connection:
            row = connection.execute(
                f"SELECT {_COLUMNS} FROM checks c"
                " WHERE c.name = %s AND (c.version = %s OR %s::integer IS NULL)"
                " ORDER BY c.version DESC LIMIT 1",
                (name, version, version),
            ).fetchone()
        if row is None:
            raise CheckError(_NO_VERSION, code="check_missing")
        return _check(row)

    def in_use_before(self, name: str, version: int) -> Check | None:
        """The newest version older than this one that is active on a server, or None.

        It is what activating this version changes, and what to compare it with (SRV-04). The
        version just before may be a draft nobody approved, and comparing with that one would show
        only the last small step of a large change. See `activation` for the servers it is on.
        """
        with self.database.transaction() as connection:
            row = connection.execute(
                f"SELECT {_COLUMNS} FROM checks c"
                " JOIN check_activations a USING (name, version)"
                " WHERE c.name = %s AND c.version < %s AND a.state = 'active'"
                f" AND EXISTS (SELECT 1 FROM check_activation_servers s {_REGISTERED}"
                " WHERE s.name = c.name AND s.version = c.version)"
                " ORDER BY c.version DESC LIMIT 1",
                (name, version),
            ).fetchone()
        return _check(row) if row else None

    def examples(self, name: str, version: int) -> list[CheckExample]:
        """Return the examples a version was verified on. Raises CheckError if there is none."""
        with self.database.transaction() as connection:
            _author(connection, name, version)
            rows = connection.execute(
                "SELECT expected, snapshot FROM check_examples"
                " WHERE name = %s AND version = %s ORDER BY seq",
                (name, version),
            ).fetchall()
        return [CheckExample(Status(expected), _example(data)) for expected, data in rows]

    def named(self, advisories: Iterable[str]) -> frozenset[str]:
        """Those of the vulnerabilities that some check is about, whoever wrote it and whatever
        became of it: one an administrator dismissed is not written again (AGT-05)."""
        with self.database.transaction() as connection:
            rows = connection.execute(
                "SELECT DISTINCT a.id FROM checks c, unnest(c.advisories) AS a(id)"
                " WHERE a.id = ANY(%s::text[])",
                (list(advisories),),
            ).fetchall()
        return frozenset(advisory_id for (advisory_id,) in rows)

    def all(self) -> list[Check]:
        """Return every version of every check, ordered by name and version."""
        with self.database.transaction() as connection:
            rows = connection.execute(
                f"SELECT {_COLUMNS} FROM checks c ORDER BY c.name, c.version"
            ).fetchall()
        return [_check(row) for row in rows]

    def drafts(self) -> list[WaitingDraft]:
        """The drafts an administrator has to decide on, newest first (SRV-04).

        One with a newer version of the check is left out: a check that took several tries leaves
        its earlier ones as drafts, and the newer version was decided on or waits in its place. A
        version taken off every server is a draft again, and so is listed. For administrators
        only, never for the model (AGT-04).
        """
        with self.database.transaction() as connection:
            rows = connection.execute(
                f"SELECT {_COLUMNS}, c.created_at, u.login, {_UNTRIED},"
                " (SELECT array_agg(latest.status) FROM"
                f" (SELECT DISTINCT ON (s.server) s.status FROM check_trials s {_REGISTERED}"
                " WHERE s.name = c.name AND s.version = c.version"
                " ORDER BY s.server, s.id DESC) latest)"
                " FROM checks c JOIN check_activations a USING (name, version)"
                " LEFT JOIN users u ON u.id = c.created_by"
                " WHERE a.state = 'draft' AND NOT EXISTS"
                " (SELECT 1 FROM checks n WHERE n.name = c.name AND n.version > c.version)"
                " ORDER BY c.created_at DESC, c.name"
            ).fetchall()
        return [
            WaitingDraft(_check(row), written_at, login, untried, Counter(map(Status, seen or ())))
            for *row, written_at, login, untried, seen in rows
        ]

    def activation(self, name: str, version: int) -> Activation:
        """Raises CheckError if there is no such version."""
        with self.database.transaction() as connection:
            if _author(connection, name, version) is Author.ADMIN:
                servers = connection.execute("SELECT name FROM servers ORDER BY name").fetchall()
                return Activation(ActivationState.ACTIVE, tuple(s for (s,) in servers))
            (state,) = connection.execute(
                "SELECT state FROM check_activations WHERE name = %s AND version = %s",
                (name, version),
            ).fetchone()
            servers = connection.execute(
                f"SELECT s.server FROM check_activation_servers s {_REGISTERED}"
                " WHERE s.name = %s AND s.version = %s ORDER BY s.server",
                (name, version),
            ).fetchall()
        return Activation(ActivationState(state), tuple(s for (s,) in servers))

    def save_trial(self, trial: CheckTrial, *, actor: int | None = None) -> CheckTrial:
        """Keep what a version made of a server, and return it with its time.

        Raises CheckError if there is no such version, or the check did not run: such a trial
        would open the activation of a check nobody saw at work (SRV-04).
        """
        result, unknown = trial.result, trial.result.unknown
        if not trial.ran:
            raise CheckError("The check did not run, so there is no verdict to keep")
        with self.database.transaction() as connection:
            _author(connection, result.check, result.version)
            (tried_at,) = connection.execute(
                "INSERT INTO check_trials (name, version, server, status, detail, unknown_subject,"
                " unknown_reason, unknown_detail, applies, collected_at, actor_id, by_code)"
                " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING created_at",
                (
                    result.check,
                    result.version,
                    result.server,
                    result.status,
                    result.detail,
                    unknown.subject if unknown else None,
                    unknown.reason if unknown else None,
                    unknown.detail if unknown else None,
                    trial.applies,
                    trial.collected_at,
                    actor,
                    trial.by_code,
                ),
            ).fetchone()
        return replace(trial, tried_at=tried_at)

    def trials(self, name: str, version: int) -> list[CheckTrial]:
        """The latest trial of a version on each server still registered, by server name.

        For administrators only, never for the model (AGT-04). Raises CheckError if there is no
        such version.
        """
        with self.database.transaction() as connection:
            _author(connection, name, version)
            rows = connection.execute(
                "SELECT DISTINCT ON (s.server) s.server, s.status, s.detail, s.unknown_subject,"
                " s.unknown_reason, s.unknown_detail, s.applies, s.collected_at, s.created_at,"
                " s.by_code"
                f" FROM check_trials s {_REGISTERED}"
                " WHERE s.name = %s AND s.version = %s ORDER BY s.server, s.id DESC",
                (name, version),
            ).fetchall()
        return [_trial(name, version, row) for row in rows]

    def needs_trial(self, name: str, version: int) -> bool:
        """Whether an administrator has to see a verdict of it before it can be activated (SRV-04).

        Raises CheckError if there is no such version.
        """
        with self.database.transaction() as connection:
            return _author(connection, name, version) is Author.MODEL and _untried(
                connection, name, version
            )

    def activate(
        self, name: str, version: int, server: str | None = None, *, actor: int | None = None
    ) -> None:
        """Apply a version written by the model to one server, or to all servers if None.

        "All servers" are the servers registered now; one registered later is not included until
        an administrator applies it there (SRV-04, see activated_on_all_servers). Activating more
        servers adds to those it already applies to. Raises CheckError if there is no such
        version, an administrator wrote it, no administrator saw a verdict of it yet, or the
        server is not registered.
        """
        with self.database.transaction() as connection:
            _model_version(connection, name, version)
            if _untried(connection, name, version):
                raise CheckError(
                    "No administrator has seen its verdict on a server yet: try it on one first",
                    code="check_not_tried",
                )
            registered = [
                s for (s,) in connection.execute("SELECT name FROM servers FOR SHARE").fetchall()
            ]
            if server is not None and server not in registered:
                raise CheckError("No server is registered under that name", code="server_missing")
            chosen = [server] if server is not None else sorted(registered)
            if not chosen:
                raise CheckError("No server is registered", code="no_servers")
            _set_state(connection, name, version, ActivationState.ACTIVE)
            if server is None:
                connection.execute(
                    "UPDATE check_activations SET all_servers = true"
                    " WHERE name = %s AND version = %s",
                    (name, version),
                )
            action = "activate" if server is not None else "activate_all"
            with connection.cursor() as cursor:
                cursor.executemany(
                    "INSERT INTO check_activation_servers (name, version, server)"
                    " VALUES (%s, %s, %s) ON CONFLICT DO NOTHING",
                    [(name, version, s) for s in chosen],
                )
                cursor.executemany(
                    "INSERT INTO check_activation_events (name, version, action, server, actor_id)"
                    " VALUES (%s, %s, %s, %s, %s)",
                    [(name, version, action, s, actor) for s in chosen],
                )

    def dismiss(self, name: str, version: int, *, actor: int | None = None) -> None:
        """Leave a version inactive everywhere, whatever its state, without removing it.

        Raises CheckError as `activate` does.
        """
        with self.database.transaction() as connection:
            _model_version(connection, name, version)
            _drop_servers(connection, name, version)
            _set_state(connection, name, version, ActivationState.DISMISSED)
            _record(connection, name, version, "dismiss", None, actor)

    def deactivate(
        self, name: str, version: int, server: str | None = None, *, actor: int | None = None
    ) -> None:
        """Stop applying a version on one server, or everywhere (back to a draft) if None.

        A version left on no server is a draft again. Raises CheckError as `activate` does, or if
        the version is not active on the server named.
        """
        with self.database.transaction() as connection:
            _model_version(connection, name, version)
            if server is None:
                _drop_servers(connection, name, version)
                _set_state(connection, name, version, ActivationState.DRAFT)
                _record(connection, name, version, "deactivate_all", None, actor)
                return
            removed = connection.execute(
                "DELETE FROM check_activation_servers"
                " WHERE name = %s AND version = %s AND server = %s",
                (name, version, server),
            )
            if removed.rowcount == 0:
                raise CheckError(
                    "The version is not active on that server", code="check_not_active"
                )
            _record(connection, name, version, "deactivate", server, actor)
            _draft_if_unused(connection, [(name, version)])

    def active_for(self, server: str) -> list[Check]:
        """Return the checks that take part in scheduled verdicts on a server.

        That is, for each check, the newest version that is active on the server, or the newest
        version of a check by an administrator. Drafts and dismissed versions never appear.
        """
        with self.database.transaction() as connection:
            rows = connection.execute(
                f"SELECT DISTINCT ON (c.name) {_COLUMNS} FROM checks c"
                " WHERE c.author = 'admin' OR EXISTS (SELECT 1 FROM check_activations a"
                f" JOIN check_activation_servers s USING (name, version) {_REGISTERED}"
                " WHERE a.name = c.name AND a.version = c.version AND a.state = 'active'"
                " AND s.server = %s)"
                " ORDER BY c.name, c.version DESC",
                (server,),
            ).fetchall()
        return [_check(row) for row in rows]

    def in_use(self) -> list[CheckInUse]:
        """The versions active on a registered server, by name and the newest first, and the newest
        version of each check by an administrator (SRV-04).

        A version replaced by a newer one on every server it is active on is told too, as it
        comes back into use there once the newer one is turned off.
        """
        with self.database.transaction() as connection:
            registered = connection.execute("SELECT name FROM servers ORDER BY name").fetchall()
            by_admins = connection.execute(
                f"SELECT DISTINCT ON (c.name) {_COLUMNS} FROM checks c"
                " WHERE c.author = 'admin' ORDER BY c.name, c.version DESC"
            ).fetchall()
            rows = connection.execute(
                f"SELECT {_COLUMNS}, array_agg(s.server ORDER BY s.server),"
                # The newest active version on each of those servers, which is the one used.
                " array_agg((SELECT max(b.version) FROM check_activations b"
                " JOIN check_activation_servers n USING (name, version)"
                " WHERE b.name = c.name AND b.state = 'active' AND n.server = s.server"
                " AND n.created_at >= g.registered_at) ORDER BY s.server)"
                " FROM checks c JOIN check_activations a USING (name, version)"
                f" JOIN check_activation_servers s USING (name, version) {_REGISTERED}"
                " WHERE a.state = 'active'"
                f" GROUP BY {_COLUMNS}"
            ).fetchall()
        shown = [CheckInUse(_check(row), tuple(s for (s,) in registered)) for row in by_admins]
        for *row, servers, used in rows:
            check = _check(row)
            newest = dict(zip(servers, used, strict=True))
            shown.append(
                CheckInUse(
                    check,
                    tuple(s for s, version in newest.items() if version == check.version),
                    {s: version for s, version in newest.items() if version != check.version},
                )
            )
        return sorted(shown, key=lambda each: (each.check.name, -each.check.version))

    def active(self, name: str, server: str) -> Check:
        """Return the version of a check that takes part in scheduled verdicts on a server.

        Raises CheckError if none does, as for a draft (AGT-04).
        """
        for check in self.active_for(server):
            if check.name == name:
                return check
        raise CheckError(f"No version of {name} is active on {server}")

    def activated_on_all_servers(self) -> list[Check]:
        """The versions still active that were last applied to all servers, newest first by name.

        When a server is registered, the administrator is asked whether to apply these to it as
        well: they are never applied on their own (SRV-04).
        """
        with self.database.transaction() as connection:
            rows = connection.execute(
                f"SELECT {_COLUMNS} FROM checks c"
                " JOIN check_activations a USING (name, version)"
                " WHERE a.state = 'active' AND a.all_servers"
                " ORDER BY c.name, c.version DESC"
            ).fetchall()
        return [_check(row) for row in rows]

    def forget_server(self, server: str, *, actor: int | None = None) -> None:
        """Remove activations limited to a server that was unregistered.

        A version left on no server is a draft again, so a server registered later under the
        same name never inherits them.
        """
        with self.database.transaction() as connection:
            # Lock the versions first, in a fixed order, as activate and deactivate do: one
            # activated on another server meanwhile is then seen, and stays active.
            connection.execute(
                "SELECT 1 FROM check_activations a WHERE EXISTS (SELECT 1 FROM"
                " check_activation_servers s WHERE s.name = a.name AND s.version = a.version"
                " AND s.server = %s) ORDER BY a.name, a.version FOR UPDATE",
                (server,),
            )
            removed = connection.execute(
                "DELETE FROM check_activation_servers WHERE server = %s RETURNING name, version",
                (server,),
            ).fetchall()
            for name, version in removed:
                _record(connection, name, version, "forget", server, actor)
            _draft_if_unused(connection, removed)


def _check(row: tuple) -> Check:
    name, source, author, version, advisories = row
    return Check(name, source, Author(author), version, tuple(advisories))


def _author(connection: psycopg.Connection, name: str, version: int) -> Author:
    row = connection.execute(
        "SELECT author FROM checks WHERE name = %s AND version = %s", (name, version)
    ).fetchone()
    if row is None:
        raise CheckError(_NO_VERSION, code="check_missing")
    return Author(row[0])


def _model_version(connection: psycopg.Connection, name: str, version: int) -> None:
    if _author(connection, name, version) is Author.ADMIN:
        raise CheckError(
            "A check by an administrator applies everywhere without activation",
            code="check_always_applies",
        )
    connection.execute(
        "SELECT 1 FROM check_activations WHERE name = %s AND version = %s FOR UPDATE",
        (name, version),
    )


def _untried(connection: psycopg.Connection, name: str, version: int) -> bool:
    """Whether a version cannot be activated yet, as _UNTRIED tells."""
    (untried,) = connection.execute(
        f"SELECT {_UNTRIED} FROM check_activations a WHERE a.name = %s AND a.version = %s",
        (name, version),
    ).fetchone()
    return untried


def _trial(name: str, version: int, row: tuple) -> CheckTrial:
    server, status, detail, subject, reason, unread, applies, collected_at, *when = row
    unknown = Unknown(subject, UnknownReason(reason), unread) if reason else None
    result = CheckResult(server, name, Status(status), detail, unknown, version)
    return CheckTrial(result, applies, collected_at, *when)


def _set_state(
    connection: psycopg.Connection, name: str, version: int, state: ActivationState
) -> None:
    """Change the state. A version that leaves `active` is no longer applied to all servers."""
    connection.execute(
        "UPDATE check_activations SET state = %s, all_servers = all_servers AND %s"
        " WHERE name = %s AND version = %s",
        (state, state is ActivationState.ACTIVE, name, version),
    )


def _drop_servers(connection: psycopg.Connection, name: str, version: int) -> None:
    connection.execute(
        "DELETE FROM check_activation_servers WHERE name = %s AND version = %s", (name, version)
    )


def _draft_if_unused(connection: psycopg.Connection, versions: Sequence[tuple[str, int]]) -> None:
    """Make those of the versions left on no server drafts again."""
    if not versions:
        return
    names, numbers = zip(*versions, strict=True)
    connection.execute(
        "UPDATE check_activations a SET state = 'draft', all_servers = false"
        " WHERE state = 'active' AND (name, version) IN"
        " (SELECT * FROM unnest(%s::text[], %s::integer[]))"
        " AND NOT EXISTS (SELECT 1 FROM check_activation_servers s"
        " WHERE s.name = a.name AND s.version = a.version)",
        (list(names), list(numbers)),
    )


def _record(
    connection: psycopg.Connection,
    name: str,
    version: int,
    action: str,
    server: str | None,
    actor: int | None,
) -> None:
    connection.execute(
        "INSERT INTO check_activation_events (name, version, action, server, actor_id)"
        " VALUES (%s, %s, %s, %s, %s)",
        (name, version, action, server, actor),
    )


def _snapshot(example: CheckExample) -> dict[str, Any]:
    snapshot = example.snapshot
    return {
        "collected_at": snapshot.collected_at.isoformat(),
        "facts": dict(snapshot.facts),
        "packages": [
            [p.ecosystem, p.name, p.version, p.location] for p in snapshot.inventory.packages
        ],
    }


def _example(data: dict[str, Any]) -> Snapshot:
    return Snapshot(
        EXAMPLE_SERVER,
        datetime.fromisoformat(data["collected_at"]),
        inventory=Inventory(tuple(Package(*p) for p in data["packages"])),
        facts={
            name: tuple(value) if isinstance(value, list) else value
            for name, value in data["facts"].items()
        },
    )
