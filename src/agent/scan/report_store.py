from dataclasses import replace

import psycopg

from agent.results import CheckResult, Finding, ServerReport, Status
from agent.storage import Database

_OPEN_FINDINGS = (
    "SELECT advisory_id, ecosystem, package, location FROM findings"
    " WHERE server = %s AND resolved_at IS NULL"
)
_OPEN_CHECKS = (
    'SELECT "check", version, status FROM check_results WHERE server = %s AND resolved_at IS NULL'
)


class ReportStore:
    """The results of each server, to tell new ones from known ones (VUL-06).

    Results are never deleted: a resolved one keeps when it was first and last seen and when it
    was resolved (#58).
    """

    def __init__(self, database: Database) -> None:
        self.database = database

    def only_new(self, report: ServerReport) -> ServerReport:
        """Return the report without the findings and check results that were saved before.

        A finding is the same while its advisory, package and place are, even if the installed
        version changes. A check result is new when its verdict or the check's version changes.
        Unknowns are left in, so an unreachable server is reported every time (OPS-01).
        """
        with self.database.transaction() as connection:
            findings = set(connection.execute(_OPEN_FINDINGS, (report.server,)).fetchall())
            checks = set(connection.execute(_OPEN_CHECKS, (report.server,)).fetchall())
        return replace(
            report,
            findings=tuple(f for f in report.findings if _finding_key(f) not in findings),
            check_results=tuple(r for r in report.check_results if _check_key(r) not in checks),
        )

    def save(self, report: ServerReport) -> None:
        """Record the results of a server, and mark as resolved those that are gone.

        Only a complete report, with no unknowns, resolves what it does not mention: a server or
        place that could not be read is not taken as fixed. A check that could not run keeps its
        last verdict until it runs again.
        """
        complete = not report.unknowns
        with self.database.transaction() as connection:
            for finding in report.findings:
                _save_finding(connection, finding, report)
            for result in report.check_results:
                _save_check(connection, result, report)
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


def _save_finding(connection: psycopg.Connection, finding: Finding, report: ServerReport) -> None:
    values = (
        finding.version,
        finding.fix,
        finding.fixed_version,
        finding.malicious,
        report.collected_at,
    )
    key = (report.server, *_finding_key(finding))
    updated = connection.execute(
        "UPDATE findings SET version = %s, fix = %s, fixed_version = %s, malicious = %s,"
        " collected_at = %s, last_seen = clock_timestamp()"
        " WHERE server = %s AND advisory_id = %s AND ecosystem = %s AND package = %s"
        " AND location = %s AND resolved_at IS NULL",
        (*values, *key),
    )
    if updated.rowcount == 0:
        connection.execute(
            "INSERT INTO findings (version, fix, fixed_version, malicious, collected_at,"
            " server, advisory_id, ecosystem, package, location)"
            " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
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
