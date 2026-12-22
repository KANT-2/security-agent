from bisect import bisect_right
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import replace
from datetime import datetime

import psycopg

from agent.results import Severity, Status, UnknownReason
from agent.scan.history_change import HistoryChange
from agent.scan.history_change_kind import HistoryChangeKind
from agent.scan.history_scan import HistoryScan
from agent.scan.history_suppression import HistorySuppression
from agent.scan.look_action import LookAction
from agent.scan.server_history import ServerHistory
from agent.scan.suppression_target import SuppressionTarget
from agent.snapshots import ServerChangeKind
from agent.storage import MONTHS_KEPT, Database

# How many scans one part holds, and how many changes of each.
SCANS = 50
MOST_CHANGES = 200

_BEFORE = "(%(before)s::timestamptz IS NULL OR at < %(before)s)"
_LOOKS = (
    "SELECT at, action, reason FROM server_looks"
    f" WHERE server = %(server)s AND at >= %(since)s AND {_BEFORE}"
    " ORDER BY at DESC LIMIT %(limit)s"
)
_NEXT_LOOK = "SELECT min(at) FROM server_looks WHERE server = %(server)s AND at >= %(before)s"
_MANUAL = f"""
    SELECT s.at, u.login, e.event, e.detail FROM (
        SELECT at, scan, server, actor_id FROM server_scan_events
        WHERE server = %(server)s AND event = 'started' AND at >= %(since)s AND {_BEFORE}
        ORDER BY at DESC LIMIT %(limit)s
    ) s
    LEFT JOIN users u ON u.id = s.actor_id
    LEFT JOIN server_scan_events e
        ON e.server = s.server AND e.scan = s.scan AND e.event <> 'started'
"""
_RUNS = "SELECT at, event, detail FROM scheduled_scan_runs WHERE at >= %(since)s ORDER BY at, id"

# Each result once when it was first found and once when it was no longer there. One last seen
# before the server was registered is another server's of the same name.
_CHANGED = """
    SELECT c.at, c.gone, {columns} FROM {table} f
    CROSS JOIN LATERAL (VALUES (f.first_seen, false), (f.resolved_at, true)) AS c (at, gone)
    WHERE f.server = %(server)s AND f.last_seen >= %(registered)s
      AND c.at >= %(since)s AND (%(before)s::timestamptz IS NULL OR c.at < %(before)s)
    ORDER BY c.at, f.id
"""
_FINDINGS = _CHANGED.format(
    table="findings",
    columns="f.advisory_id, f.ecosystem || '/' || f.package || ' ' || f.version, f.location,"
    " f.malicious",
)
_CHECKS = _CHANGED.format(table="check_results", columns='f."check", f.version, f.status')
_UNKNOWNS = _CHANGED.format(table="unknown_results", columns="f.subject, f.reason")

_SUPPRESSIONS = """
    SELECT c.at, c.event, s.target_kind, s.target, s.reason, s.expires_at, c.login,
        s.severity
    FROM suppressions s
    JOIN suppression_servers p ON p.suppression_id = s.id AND p.server = %(server)s
    JOIN users m ON m.id = s.created_by
    LEFT JOIN suppression_revocations v
        ON v.suppression_id = s.id AND v.revoked_at < s.expires_at
    LEFT JOIN users w ON w.id = v.revoked_by
    CROSS JOIN LATERAL (VALUES (s.created_at, 'made', m.login),
        (coalesce(v.revoked_at, s.expires_at),
         CASE WHEN v.revoked_at IS NULL THEN 'expired' ELSE 'revoked' END, w.login)
    ) AS c (at, event, login)
    WHERE s.created_at >= %(registered)s AND c.at <= clock_timestamp()
      AND c.at >= %(since)s AND (%(before)s::timestamptz IS NULL OR c.at < %(before)s)
    ORDER BY c.at DESC, s.id DESC
"""

_ORDER = list(HistoryChangeKind)


class ServerHistoryStore:
    """Reads what the scans of a server found over time, from what they stored (#209).

    It writes nothing. A change belongs to the latest scan that began before it was saved. It goes
    back as far as the logs of the scans do, and never past the server's registration.
    """

    def __init__(self, database: Database) -> None:
        self.database = database

    def of(self, server: str, before: datetime | None = None) -> ServerHistory:
        """The history of a registered server, newest first, or what is `before` a time of it."""
        with self.database.transaction() as connection:
            row = connection.execute(
                "SELECT registered_at, greatest(registered_at,"
                " clock_timestamp() - make_interval(months => %s)) FROM servers WHERE name = %s",
                (MONTHS_KEPT, server),
            ).fetchone()
            if row is None:
                return ServerHistory()
            registered, since = row
            asked = {
                "server": server,
                "registered": registered,
                "since": since,
                "before": before,
                "limit": SCANS + 1,
            }
            scans = _scans(connection, asked)
            more = len(scans) > SCANS
            scans = scans[:SCANS]
            if more:
                asked["since"] = scans[-1].at
            changes = _changes(connection, asked)
            suppressions = [
                HistorySuppression(
                    at,
                    event,
                    SuppressionTarget(kind),
                    *rest,
                    severity=Severity(severity) if severity else None,
                )
                for at, event, kind, *rest, severity in connection.execute(
                    _SUPPRESSIONS, asked
                ).fetchall()
            ]
        return ServerHistory(
            tuple(_with_changes(scans, changes)),
            tuple(suppressions),
            scans[-1].at if more else None,
        )


def _scans(connection: psycopg.Connection, asked: dict) -> list[HistoryScan]:
    """The scans asked for, newest first, one more than a part holds if there are more.

    Scheduled ones are told by what they did with the server. A run failed for the server too if
    it failed after it looked at it. One that never did is told by itself: it failed before, or
    is from before looks were recorded.
    """
    looks = connection.execute(_LOOKS, asked).fetchall()
    starts, ends = _runs(connection.execute(_RUNS, asked).fetchall())

    def run_of(at: datetime) -> int | None:
        number = bisect_right(starts, at) - 1
        return number if number >= 0 else None

    scans = []
    looked = set()
    for at, action, reason in looks:
        number = run_of(at)
        looked.add(number)
        ended, failure = ends[number] if number is not None else (None, "")
        why = ServerChangeKind(reason) if reason else None
        # A look after the run's end is of a scan from the command line, which records no run.
        failed = failure if ended is not None and at <= ended else ""
        scans.append(HistoryScan(at, action=LookAction(action), reason=why, failure=failed))
    if asked["before"] is not None:
        # The look of a run can be in the part before this one, and its start in this one.
        (later,) = connection.execute(_NEXT_LOOK, asked).fetchone()
        looked.add(run_of(later) if later is not None else None)
    for number, (at, (ended, failure)) in enumerate(zip(starts, ends, strict=True)):
        past = asked["before"] is None or at < asked["before"]
        if past and ended is not None and number not in looked:
            scans.append(HistoryScan(at, failure=failure))
    for at, login, event, detail in connection.execute(_MANUAL, asked).fetchall():
        verdict = Status(detail) if event == "finished" else None
        failure = detail if event == "failed" else ""
        scans.append(HistoryScan(at, True, login, None, None, event is not None, verdict, failure))
    return sorted(scans, key=lambda scan: scan.at, reverse=True)[: asked["limit"]]


def _runs(
    events: list[tuple[datetime, str, str]],
) -> tuple[list[datetime], list[tuple[datetime | None, str]]]:
    """When each run of the scheduled scan began, and when it ended with its failure, if any.

    A lock lets one run at a time, so an end is that of the start before it.
    """
    starts: list[datetime] = []
    ends: list[tuple[datetime | None, str]] = []
    for at, event, detail in events:
        if event == "started":
            starts.append(at)
            ends.append((None, ""))
        elif ends and ends[-1][0] is None:
            ends[-1] = (at, detail if event == "failed" else "")
    return starts, ends


def _changes(connection: psycopg.Connection, asked: dict) -> list[tuple[datetime, HistoryChange]]:
    changes = []
    for at, gone, advisory, package, location, malicious in connection.execute(_FINDINGS, asked):
        kind = HistoryChangeKind.MALICIOUS if malicious else HistoryChangeKind.VULNERABILITY
        changes.append((at, HistoryChange(kind, gone, advisory, package, location)))
    for at, gone, check, version, status in connection.execute(_CHECKS, asked):
        kind = HistoryChangeKind.CHECK
        changes.append((at, HistoryChange(kind, gone, f"{check}@{version}", status=Status(status))))
    for at, gone, subject, reason in connection.execute(_UNKNOWNS, asked):
        kind = HistoryChangeKind.UNKNOWN
        changes.append((at, HistoryChange(kind, gone, subject, reason=UnknownReason(reason))))
    return changes


def _with_changes(
    scans: list[HistoryScan], changes: list[tuple[datetime, HistoryChange]]
) -> list[HistoryScan]:
    """Give each scan what it changed. Scans come and go newest first."""
    oldest_first = scans[::-1]
    starts = [scan.at for scan in oldest_first]
    of_scan: dict[int, list[HistoryChange]] = defaultdict(list)
    for at, change in changes:
        of_scan[bisect_right(starts, at) - 1].append(change)
    given = [_with(scan, of_scan[number]) for number, scan in enumerate(oldest_first)]
    if earlier := of_scan.get(-1):
        # Stored by a scheduled scan of which nothing else is recorded, as before runs were.
        given.insert(0, _with(HistoryScan(min(at for at, _ in changes)), earlier))
    return given[::-1]


def _with(scan: HistoryScan, changes: Iterable[HistoryChange]) -> HistoryScan:
    told = sorted(_told(list(changes)), key=lambda c: (c.gone, _ORDER.index(c.kind), c.name))
    return replace(scan, changes=tuple(told[:MOST_CHANGES]), more=max(0, len(told) - MOST_CHANGES))


def _told(changes: list[HistoryChange]) -> list[HistoryChange]:
    """Leave out the checks' rows that are no news.

    A verdict that gave way to another is told by the new one alone, and an OK is news only after
    something else. A check that was OK and is not run any more is none.
    """
    checks = [change for change in changes if change.kind is HistoryChangeKind.CHECK]
    new = {_check(change) for change in checks if not change.gone}
    was_bad = {_check(c) for c in checks if c.gone and c.status is not Status.OK}
    return [
        change
        for change in changes
        if change.kind is not HistoryChangeKind.CHECK
        or (change.gone and change.status is not Status.OK and _check(change) not in new)
        or (not change.gone and (change.status is not Status.OK or _check(change) in was_bad))
    ]


def _check(change: HistoryChange) -> str:
    """The check's name without its version."""
    return change.name.rpartition("@")[0]
