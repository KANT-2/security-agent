from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime

import psycopg

from agent.results import (
    CheckResult,
    Exposure,
    ExposureKind,
    Finding,
    FixStatus,
    ServerReport,
    Severity,
    Status,
    Unknown,
    UnknownReason,
)
from agent.scan.open_finding import OpenFinding
from agent.scan.suppression import Suppression
from agent.scan.suppression_target import SuppressionTarget
from agent.storage import Database

_OPEN_FINDINGS = (
    "SELECT advisory_id, ecosystem, package, location, last_seen FROM findings"
    " WHERE server = %s AND resolved_at IS NULL"
)
_OPEN_CHECKS = (
    'SELECT "check", version, status, last_seen FROM check_results'
    " WHERE server = %s AND resolved_at IS NULL"
)
_OPEN_UNKNOWNS = (
    "SELECT subject, reason FROM unknown_results WHERE server = %s AND resolved_at IS NULL"
)
# Why nothing is known of a vulnerability on a server that has no finding of it.
NOT_JUDGED = "no scheduled scan has saved its results yet"
PARTLY_JUDGED = "its latest scheduled scan could not check everything"


class ReportStore:
    """The results of each server, to tell new ones from known ones (VUL-06).

    Results are never deleted: a resolved one keeps when it was first and last seen and when it
    was resolved (#58).
    """

    def __init__(self, database: Database) -> None:
        self.database = database

    def only_new(
        self, report: ServerReport, suppressions: Sequence[Suppression] = ()
    ) -> ServerReport:
        """Return the report without the findings and check results that were saved before.

        A finding is the same while its advisory, package and place are, even if the installed
        version changes. A check result is new when its verdict or the check's version changes.
        An unknown is the same while its subject and reason are: one that stays is told once, so
        an unreachable server is not reported at every scan (VUL-06, 2026-12-19). One that went
        away and came back, or whose reason changed, is new again.

        `suppressions` are the server's, ended ones included (AGT-04). What one in force covers is
        left out: a finding of its advisory, or a vulnerable verdict of its check. A known result
        whose suppression ended after it was last saved is new once more, so a suppression that
        runs out or is revoked is reported instead of forgotten.
        """
        now = datetime.now(UTC)
        hidden: set[tuple[SuppressionTarget, str]] = set()
        ended: dict[tuple[SuppressionTarget, str], datetime] = {}
        for suppression in suppressions:
            target = (suppression.target_kind, suppression.target)
            if suppression.in_force(now):
                hidden.add(target)
            elif suppression.ends_at <= now:
                ended[target] = max(suppression.ends_at, ended.get(target, suppression.ends_at))
        with self.database.transaction() as connection:
            findings = {
                tuple(key): seen
                for *key, seen in connection.execute(_OPEN_FINDINGS, (report.server,)).fetchall()
            }
            checks = {
                tuple(key): seen
                for *key, seen in connection.execute(_OPEN_CHECKS, (report.server,)).fetchall()
            }
            unknowns = {
                tuple(key)
                for key in connection.execute(_OPEN_UNKNOWNS, (report.server,)).fetchall()
            }

        def new(seen: datetime | None, target: tuple[SuppressionTarget, str]) -> bool:
            if target in hidden:
                return False
            return seen is None or (target in ended and seen < ended[target])

        def new_check(result: CheckResult) -> bool:
            seen = checks.get(_check_key(result))
            if result.status is not Status.VULNERABLE:
                return seen is None
            return new(seen, (SuppressionTarget.CHECK, result.check))

        return replace(
            report,
            findings=tuple(
                finding
                for finding in report.findings
                if new(
                    findings.get(_finding_key(finding)),
                    (SuppressionTarget.ADVISORY, finding.advisory_id),
                )
            ),
            check_results=tuple(r for r in report.check_results if new_check(r)),
            unknowns=tuple(u for u in report.unknowns if _unknown_key(u) not in unknowns),
        )

    def open_findings(self, server: str | None = None) -> list[OpenFinding]:
        """The findings not resolved yet, of one registered server or of all of them (#59).

        Only those found since the server was registered: a server registered again under the
        same name does not inherit its predecessor's. A finding still open from before is found
        again by its scans, so it is the time it was last seen that counts.
        """
        with self.database.transaction() as connection:
            rows = connection.execute(
                "SELECT f.server, f.advisory_id, f.ecosystem, f.package, f.version, f.fix,"
                " f.fixed_version, f.location, f.malicious, f.severity, f.exposure,"
                " f.exposure_names, f.collected_at"
                " FROM findings f JOIN servers v ON v.name = f.server"
                " WHERE f.resolved_at IS NULL AND f.last_seen >= v.registered_at"
                " AND (%s::text IS NULL OR f.server = %s)"
                " ORDER BY f.advisory_id, f.server, f.ecosystem, f.package, f.location",
                (server, server),
            ).fetchall()
        return [
            OpenFinding(
                Finding(
                    *head,
                    FixStatus(fix),
                    fixed,
                    location or None,
                    malicious,
                    Severity(severity) if severity else None,
                    exposure=Exposure(ExposureKind(exposure), tuple(names)) if exposure else None,
                ),
                at,
            )
            for *head, fix, fixed, location, malicious, severity, exposure, names, at in rows
        ]

    def open_report(self, server: str) -> tuple[ServerReport, datetime] | None:
        """What is stored and still open on a registered server, and when a scan last saved its
        results (#209). None if none did since the server was registered.

        Software nothing here can check is not stored, so the report does not list it. A check
        that could not run now is in it twice, as its last verdict stays until it runs again.
        """
        with self.database.transaction() as connection:
            row = connection.execute(
                "SELECT v.registered_at, j.last_judged FROM servers v JOIN judged_servers j"
                " ON j.server = v.name AND j.last_judged >= v.registered_at WHERE v.name = %s",
                (server,),
            ).fetchone()
            if row is None:
                return None
            registered, judged = row
            checks = connection.execute(
                'SELECT "check", status, detail, unknown_subject, unknown_reason, unknown_detail,'
                " version, collected_at FROM check_results"
                " WHERE server = %s AND resolved_at IS NULL AND last_seen >= %s"
                ' ORDER BY "check", status DESC',
                (server, registered),
            ).fetchall()
            unknowns = connection.execute(
                "SELECT subject, reason, detail, collected_at FROM unknown_results"
                " WHERE server = %s AND resolved_at IS NULL AND last_seen >= %s"
                " ORDER BY subject, reason",
                (server, registered),
            ).fetchall()
        found = self.open_findings(server)
        times = [f.collected_at for f in found] + [row[-1] for row in (*checks, *unknowns)]
        report = ServerReport(
            server,
            tuple(each.finding for each in found),
            tuple(
                CheckResult(
                    server,
                    check,
                    Status(status),
                    detail,
                    Unknown(subject, UnknownReason(reason), why) if reason else None,
                    version,
                )
                for check, status, detail, subject, reason, why, version, _ in checks
            ),
            tuple(Unknown(s, UnknownReason(reason), detail) for s, reason, detail, _ in unknowns),
            max((at for at in times if at is not None), default=None),
        )
        return report, judged

    def vulnerable_checks(self) -> list[CheckResult]:
        """The checks whose latest verdict on a registered server is vulnerable, by name.

        Only since the server was registered, as for open_findings.
        """
        with self.database.transaction() as connection:
            rows = connection.execute(
                'SELECT c.server, c."check", c.detail, c.version FROM check_results c'
                " JOIN servers v ON v.name = c.server"
                " WHERE c.resolved_at IS NULL AND c.status = 'vulnerable'"
                " AND c.last_seen >= v.registered_at"
                ' ORDER BY c."check", c.server'
            ).fetchall()
        return [
            CheckResult(server, check, Status.VULNERABLE, detail, version=version)
            for server, check, detail, version in rows
        ]

    def not_settled(self) -> list[Unknown]:
        """The registered servers whose lack of a finding does not mean they are clean (CHK-04).

        Those no scheduled scan has judged since they were registered, and those with something
        open that it could not check. The subject is the server's registered name.
        """
        with self.database.transaction() as connection:
            rows = connection.execute(
                "SELECT v.name, j.server IS NOT NULL FROM servers v"
                " LEFT JOIN judged_servers j"
                " ON j.server = v.name AND j.last_judged >= v.registered_at"
                " WHERE j.server IS NULL OR EXISTS (SELECT FROM unknown_results u"
                " WHERE u.server = v.name AND u.resolved_at IS NULL"
                " AND u.last_seen >= v.registered_at)"
                " ORDER BY v.name"
            ).fetchall()
        return [
            Unknown(name, UnknownReason.INCOMPLETE, PARTLY_JUDGED)
            if judged
            else Unknown(name, UnknownReason.NOT_COLLECTED, NOT_JUDGED)
            for name, judged in rows
        ]

    def save(self, report: ServerReport) -> None:
        """Record the results of a server, and mark as resolved those that are gone.

        Only a complete report, with no unknowns, resolves what it does not mention: a server or
        place that could not be read is not taken as fixed. A check that could not run keeps its
        last verdict until it runs again. Unknowns are kept too, and every one the report no
        longer has is resolved: it is told again if it comes back.
        """
        complete = not report.unknowns
        with self.database.transaction() as connection:
            for finding in report.findings:
                _save_finding(connection, finding, report)
            for result in report.check_results:
                _save_check(connection, result, report)
            _save_unknowns(connection, report)
            connection.execute(
                "INSERT INTO judged_servers (server) VALUES (%s)"
                " ON CONFLICT (server) DO UPDATE SET last_judged = clock_timestamp()",
                (report.server,),
            )
            if not complete:
                return
            seen = [
                list(column) for column in zip(*map(_finding_key, report.findings), strict=True)
            ]
            connection.execute(
                "UPDATE findings SET resolved_at = clock_timestamp()"
                " WHERE server = %s AND resolved_at IS NULL"
                " AND (advisory_id, ecosystem, package, location) NOT IN"
                " (SELECT * FROM unnest(%s::text[], %s::text[], %s::text[], %s::text[]))",
                (report.server, *(seen or [[], [], [], []])),
            )
            connection.execute(
                "UPDATE check_results SET resolved_at = clock_timestamp()"
                ' WHERE server = %s AND resolved_at IS NULL AND NOT "check" = ANY(%s)',
                (report.server, [r.check for r in report.check_results]),
            )


def _finding_key(finding: Finding) -> tuple[str, str, str, str]:
    return (finding.advisory_id, finding.ecosystem, finding.package, finding.location or "")


def _check_key(result: CheckResult) -> tuple[str, int, str]:
    return (result.check, result.version, result.status.value)


def _unknown_key(unknown: Unknown) -> tuple[str, str]:
    return (unknown.subject, unknown.reason.value)


def _save_unknowns(connection: psycopg.Connection, report: ServerReport) -> None:
    """Keep the report's unknowns, and resolve the server's open ones it no longer has."""
    keys = []
    for unknown in report.unknowns:
        key = (report.server, *_unknown_key(unknown))
        keys.append(key[1:])
        updated = connection.execute(
            "UPDATE unknown_results SET detail = %s, collected_at = %s,"
            " last_seen = clock_timestamp()"
            " WHERE server = %s AND subject = %s AND reason = %s AND resolved_at IS NULL",
            (unknown.detail, report.collected_at, *key),
        )
        if updated.rowcount == 0:
            connection.execute(
                "INSERT INTO unknown_results (detail, collected_at, server, subject, reason)"
                " VALUES (%s, %s, %s, %s, %s)",
                (unknown.detail, report.collected_at, *key),
            )
    subjects, reasons = (list(column) for column in zip(*keys, strict=True)) if keys else ([], [])
    connection.execute(
        "UPDATE unknown_results SET resolved_at = clock_timestamp()"
        " WHERE server = %s AND resolved_at IS NULL"
        " AND (subject, reason) NOT IN (SELECT * FROM unnest(%s::text[], %s::text[]))",
        (report.server, subjects, reasons),
    )


def _save_finding(connection: psycopg.Connection, finding: Finding, report: ServerReport) -> None:
    values = (
        finding.version,
        finding.fix,
        finding.fixed_version,
        finding.malicious,
        # As the data rates it: lowering ends, and is applied when results are shown (AGT-04).
        finding.lowered_from or finding.severity,
        finding.exposure.kind if finding.exposure else None,
        list(finding.exposure.names) if finding.exposure else None,
        report.collected_at,
    )
    key = (report.server, *_finding_key(finding))
    updated = connection.execute(
        "UPDATE findings SET version = %s, fix = %s, fixed_version = %s, malicious = %s,"
        " severity = %s, exposure = %s, exposure_names = %s, collected_at = %s, last_seen = clock_timestamp()"
        " WHERE server = %s AND advisory_id = %s AND ecosystem = %s AND package = %s"
        " AND location = %s AND resolved_at IS NULL",
        (*values, *key),
    )
    if updated.rowcount == 0:
        connection.execute(
            "INSERT INTO findings (version, fix, fixed_version, malicious, severity,"
            " exposure, exposure_names, collected_at, server, advisory_id, ecosystem, package, location)"
            " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (*values, *key),
        )


def _save_check(connection: psycopg.Connection, result: CheckResult, report: ServerReport) -> None:
    unknown = result.status is Status.UNKNOWN
    # A verdict replaces every other open row of the check; an unknown replaces only another
    # unknown, and leaves the last verdict open.
    connection.execute(
        "UPDATE check_results SET resolved_at = clock_timestamp()"
        ' WHERE server = %s AND "check" = %s AND resolved_at IS NULL'
        " AND (version, status) <> (%s, %s) AND (%s OR status = 'unknown')",
        (report.server, result.check, result.version, result.status, not unknown),
    )
    reason = result.unknown
    values = (
        result.detail,
        reason.subject if reason else None,
        reason.reason if reason else None,
        reason.detail if reason else None,
        report.collected_at,
    )
    key = (report.server, result.check, result.version, result.status)
    updated = connection.execute(
        "UPDATE check_results SET detail = %s, unknown_subject = %s, unknown_reason = %s,"
        " unknown_detail = %s, collected_at = %s, last_seen = clock_timestamp()"
        ' WHERE server = %s AND "check" = %s AND version = %s AND status = %s'
        " AND resolved_at IS NULL",
        (*values, *key),
    )
    if updated.rowcount == 0:
        connection.execute(
            "INSERT INTO check_results (detail, unknown_subject, unknown_reason, unknown_detail,"
            ' collected_at, server, "check", version, status)'
            " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (*values, *key),
        )
