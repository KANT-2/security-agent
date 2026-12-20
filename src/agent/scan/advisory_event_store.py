from collections.abc import Sequence
from datetime import datetime

import psycopg

from agent.scan.advisory_event import AdvisoryEvent
from agent.scan.advisory_event_kind import AdvisoryEventKind
from agent.scan.affected_package import AffectedPackage
from agent.scan.recorded_advisory_event import RecordedAdvisoryEvent
from agent.storage import Database, storable_text

# The lists of an event, as the rows name them, in the order the rows are written.
_CATEGORIES = ("new", "kev", "malicious")

_COLUMNS = "advisory_id, category, server, ecosystem, package, version, location, collected_at"


class AdvisoryEventStore:
    """The event record (#63): each event, and where each of its vulnerabilities was found.

    Only added: the app can neither change nor delete an event (AGENTS.md). Both tables are
    split by the month of the event. The values of each finding are copied, not pointed to in
    the findings table (#58), where a later scan changes the version in place, so the record
    shows them as they were. A server is kept by its registered name, not as a reference, so the
    record outlives a server that is no longer registered, as results do. There is no server
    address column (SEC-04); a location is kept as the finding has it. Nothing here goes to a
    model.
    """

    def __init__(self, database: Database) -> None:
        self.database = database

    def add(self, event: AdvisoryEvent, at: datetime | None = None) -> RecordedAdvisoryEvent:
        """Record an event, at `at` or now, in one transaction, and give it back as recorded.

        Raises ValueError for an unknown kind, for a vulnerability of the event without an
        affected package, and for an affected package of no vulnerability of the event: the
        record keeps vulnerabilities through their packages, so either would be lost unseen.
        """
        kind = AdvisoryEventKind(event.kind)
        rows = _rows(event)
        with self.database.transaction() as connection:
            event_id, recorded_at = connection.execute(
                "INSERT INTO advisory_events (at, kind)"
                " VALUES (coalesce(%s, clock_timestamp()), %s) RETURNING id, at",
                (at, kind),
            ).fetchone()
            with connection.cursor() as cursor:
                cursor.executemany(
                    f"INSERT INTO advisory_event_findings (event_id, at, seq, {_COLUMNS})"
                    " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    [(event_id, recorded_at, seq, *row) for seq, row in enumerate(rows)],
                )
            [recorded] = _read(connection, [(event_id, recorded_at, kind)])
        return recorded

    def latest_with(self, advisory_id: str) -> RecordedAdvisoryEvent | None:
        """The latest event that holds the vulnerability, or None if no kept event does.

        The ID is compared as the record keeps it, with NUL and lone surrogates replaced. Events
        moved to the archive schema after twelve months are not read (#120).
        """
        with self.database.transaction() as connection:
            found = connection.execute(
                "SELECT e.id, e.at, e.kind FROM advisory_event_findings f"
                " JOIN advisory_events e ON e.id = f.event_id AND e.at = f.at"
                " WHERE f.advisory_id = %s ORDER BY f.at DESC, f.event_id DESC LIMIT 1",
                (storable_text(advisory_id),),
            ).fetchone()
            return _read(connection, [found])[0] if found else None

    def recent(self, limit: int = 20) -> list[RecordedAdvisoryEvent]:
        """The last events, newest first."""
        with self.database.transaction() as connection:
            events = connection.execute(
                "SELECT id, at, kind FROM advisory_events ORDER BY at DESC, id DESC LIMIT %s",
                (limit,),
            ).fetchall()
            return _read(connection, events)


def _rows(event: AdvisoryEvent) -> list[tuple]:
    """The rows of an event's affected packages, each list's vulnerabilities in order."""
    rows: list[tuple] = []
    listed: set[str] = set()
    for category, advisories in zip(_CATEGORIES, (event.new, event.kev, event.malicious)):
        seen: set[str] = set()
        for advisory in advisories:
            # Two records can share an ID once it is cleaned; their packages are kept once.
            advisory_id = storable_text(advisory.id)
            if advisory_id in seen:
                continue
            seen.add(advisory_id)
            packages = event.affected_by(advisory.id)
            if not packages:
                raise ValueError(f"No affected package is given for {advisory_id!r}")
            rows += [_row(advisory_id, category, package) for package in packages]
        listed |= seen
    if any(storable_text(package.advisory_id) not in listed for package in event.affected):
        raise ValueError("An affected package is of no vulnerability of the event")
    return rows


def _row(advisory_id: str, category: str, package: AffectedPackage) -> tuple:
    location = None if package.location is None else storable_text(package.location)
    return (
        advisory_id,
        category,
        storable_text(package.server),
        storable_text(package.ecosystem),
        storable_text(package.package),
        storable_text(package.version),
        location,
        package.collected_at,
    )


def _read(connection: psycopg.Connection, events: Sequence[tuple]) -> list[RecordedAdvisoryEvent]:
    """The recorded events of (id, at, kind) rows, in the same order."""
    if not events:
        return []
    rows = connection.execute(
        f"SELECT event_id, {_COLUMNS} FROM advisory_event_findings"
        " WHERE event_id = ANY(%s) AND at >= %s ORDER BY event_id, seq",
        ([event_id for event_id, _, _ in events], min(at for _, at, _ in events)),
    ).fetchall()
    found: dict[int, list[tuple]] = {}
    for event_id, *row in rows:
        found.setdefault(event_id, []).append(tuple(row))
    return [_recorded(event_id, at, kind, found.get(event_id, [])) for event_id, at, kind in events]


def _recorded(
    event_id: int, at: datetime, kind: str, rows: Sequence[tuple]
) -> RecordedAdvisoryEvent:
    lists: dict[str, dict[str, None]] = {category: {} for category in _CATEGORIES}
    affected = []
    for advisory_id, category, server, ecosystem, package, version, location, collected in rows:
        lists[category][advisory_id] = None
        affected.append(
            AffectedPackage(advisory_id, server, ecosystem, package, version, location, collected)
        )
    return RecordedAdvisoryEvent(
        event_id,
        at,
        AdvisoryEventKind(kind),
        tuple(lists["new"]),
        tuple(lists["kev"]),
        tuple(lists["malicious"]),
        tuple(affected),
    )
