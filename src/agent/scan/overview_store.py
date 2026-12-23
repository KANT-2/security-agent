import copy
from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass

from agent.ecosystems import DistroEcosystem, get_ecosystem
from agent.packages import is_kernel
from agent.results import ExposureKind, Severity, UnknownReason, highest_severity, severity_rank
from agent.scan.package_standing import PackageStanding
from agent.scan.place_standing import PlaceStanding
from agent.scan.report_store import ReportStore
from agent.scan.server_standing import ServerStanding
from agent.scan.suppression import Suppression
from agent.scan.suppression_store import SuppressionStore
from agent.scan.suppression_target import SuppressionTarget
from agent.storage import Database

KERNEL = "kernel"
# Why a server could not be read at all.
_NOT_CONNECTED = [UnknownReason.CONNECTION_FAILED, UnknownReason.HOST_KEY_MISMATCH]

# The records found open whose ids do not say which CVE they are of, such as a GHSA or a DSA.
_UNNAMED = """
    SELECT DISTINCT advisory_id FROM findings
    WHERE resolved_at IS NULL AND advisory_id NOT LIKE '%CVE-%'
"""
# The open findings by server and package. The database counts them: a kernel alone has more than a
# thousand on each server, and every one of hundreds of servers is counted.
_PACKAGES = """
    WITH hidden AS (
        SELECT * FROM unnest(%(hidden_ids)s::text[], %(hidden_servers)s::text[]) AS h (id, server)
    ), lowered AS (
        SELECT * FROM unnest(
            %(lowered_ids)s::text[], %(lowered_servers)s::text[], %(lowered_from)s::int[],
            %(lowered_to)s::int[]
        ) AS l (id, server, rated, level)
    ), found AS (
        SELECT f.server, f.ecosystem, f.package, f.advisory_id, bool_or(f.malicious) AS malicious,
            bool_or(f.fix = 'available') AS fixable, bool_or(f.exposure = ANY(%(in_use)s)) AS running,
            max(coalesce(l.level, r.level)) AS level
        FROM findings f
        JOIN servers v ON v.name = f.server AND f.last_seen >= v.registered_at
        CROSS JOIN LATERAL (
            SELECT array_position(ARRAY['low', 'medium', 'high', 'critical'], f.severity) AS level
        ) r
        LEFT JOIN hidden h ON h.id = f.advisory_id AND h.server = f.server
        LEFT JOIN lowered l
            ON l.id = f.advisory_id AND l.server = f.server AND l.rated = r.level
        WHERE f.resolved_at IS NULL AND h.id IS NULL
        GROUP BY f.server, f.ecosystem, f.package, f.advisory_id
    ), named AS (
        SELECT * FROM unnest(%(named_ids)s::text[], %(named_cves)s::text[]) AS n (id, cve)
    ), known AS MATERIALIZED (
        SELECT advisory_id, coalesce(cve, advisory_id) AS vulnerability,
            coalesce(cve = ANY(%(kev)s), false) AS exploited
        FROM (
            SELECT advisory_id,
                coalesce(n.cve, substring(advisory_id FROM 'CVE-[0-9]+-[0-9]+')) AS cve
            FROM (SELECT DISTINCT advisory_id FROM found) each_record
            LEFT JOIN named n ON n.id = advisory_id
        ) with_cve
    ), repeated AS (
        -- How many more records than vulnerabilities a package has. Only of the packages with a
        -- record whose CVE had to be told: counting every finding apart takes twice as long.
        SELECT server, ecosystem, package, count(*) - count(DISTINCT vulnerability) AS more
        FROM found JOIN known USING (advisory_id)
        WHERE (server, ecosystem, package) IN (
            SELECT server, ecosystem, package FROM found JOIN named ON id = advisory_id
        )
        GROUP BY server, ecosystem, package
    )
    SELECT server, ecosystem, package, bool_or(malicious), max(level), bool_or(fixable),
        coalesce(bool_or(running), false), bool_or(exploited),
        count(*) - coalesce(max(more), 0),
        substring(min(
            CASE WHEN fixable THEN '0' ELSE '1' END || (4 - coalesce(level, 0)) || advisory_id
        ) FROM 3)
    FROM found JOIN known USING (advisory_id)
    LEFT JOIN repeated USING (server, ecosystem, package)
    GROUP BY server, ecosystem, package
"""
_SERVERS = """
    SELECT v.name, j.last_judged, count(u.subject),
        coalesce(bool_or(u.reason = ANY(%(reasons)s)), false)
    FROM servers v
    LEFT JOIN judged_servers j ON j.server = v.name AND j.last_judged >= v.registered_at
    LEFT JOIN unknown_results u
        ON u.server = v.name AND u.resolved_at IS NULL AND u.last_seen >= v.registered_at
    GROUP BY v.name, j.last_judged ORDER BY v.name
"""


@dataclass(frozen=True)
class _Row:
    """The open vulnerabilities of one package on one server."""

    server: str
    ecosystem: str
    package: str
    malicious: bool
    severity: Severity | None
    fixable: bool
    running: bool
    exploited: bool
    vulnerabilities: int
    advisory_id: str


class OverviewStore:
    """Where all servers stand, and what to fix first over all of them (WEB-01).

    Counted by code from what scans stored: it connects to no server, and no model takes part
    (AGT-03). What administrators suppressed is left out, and the severities they lowered count
    as lowered (AGT-04), as in the alerts.
    """

    def __init__(
        self, database: Database, reports: ReportStore, suppressions: SuppressionStore
    ) -> None:
        self.database = database
        self.reports = reports
        self.suppressions = suppressions
        self._cves: Callable[[Iterable[str]], Mapping[str, str]] = lambda records: {}

    def by_cve(self, cves: Callable[[Iterable[str]], Mapping[str, str]]) -> "OverviewStore":
        """The same, with the records of one CVE counted as one vulnerability.

        `cves` tells the CVE of each record that is about exactly one, as AdvisoryStore.cves()
        does: a GHSA and a PYSEC of one CVE both find a package, and their ids do not say so. The
        list of exploited vulnerabilities names CVEs too.
        """
        named = copy.copy(self)
        named._cves = cves
        return named

    def read(
        self, exploited: Iterable[str] = ()
    ) -> tuple[list[ServerStanding], list[PackageStanding]]:
        """servers() and packages() of one moment. The findings are counted once for both."""
        rows = self._rows(frozenset(exploited))
        return self._servers(rows), _packages(rows)

    def servers(self) -> list[ServerStanding]:
        """Every registered server by name, those never judged too (CHK-04)."""
        return self._servers(self._rows(frozenset()))

    def packages(self, exploited: Iterable[str] = ()) -> list[PackageStanding]:
        """What there is to fix over all servers, what to fix first at the top.

        Malicious packages, then what has a fix; of those the ones known to be exploited, the most
        severe, those that run, and those on more servers. `exploited` are the CVEs known to be.
        """
        return _packages(self._rows(frozenset(exploited)))

    def _servers(self, rows: list[_Row]) -> list[ServerStanding]:
        packages: dict[str, dict[tuple[str, str], list[_Row]]] = defaultdict(
            lambda: defaultdict(list)
        )
        for row in rows:
            packages[row.server][_key(row)].append(row)
        hidden = self._hidden(SuppressionTarget.CHECK)
        checks: dict[str, set[str]] = defaultdict(set)
        for result in self.reports.vulnerable_checks():
            if (result.check, result.server) not in hidden:
                checks[result.server].add(result.check)
        with self.database.transaction() as connection:
            servers = connection.execute(_SERVERS, {"reasons": _NOT_CONNECTED}).fetchall()
        return [
            ServerStanding(
                name,
                judged,
                len(packages[name]) + len(checks[name]),
                any(row.malicious for rows in packages[name].values() for row in rows),
                highest_severity(row.severity for rows in packages[name].values() for row in rows),
                unknowns,
                unreachable,
            )
            for name, judged, unknowns, unreachable in servers
        ]

    def places(self, package: str, family: str) -> list[PlaceStanding]:
        """The servers that have a package of packages(), the most severe first."""
        found: dict[str, list[_Row]] = defaultdict(list)
        for row in self._rows(frozenset()):
            if _key(row) == (package, family):
                found[row.server].append(row)
        places = []
        for server, rows in found.items():
            first = min(rows, key=lambda r: (not r.fixable, severity_rank(r.severity), r.package))
            places.append(
                PlaceStanding(
                    server,
                    first.advisory_id,
                    highest_severity(row.severity for row in rows),
                    any(row.fixable for row in rows),
                    max(row.vulnerabilities for row in rows),
                )
            )
        return sorted(places, key=lambda p: (severity_rank(p.severity), p.server))

    def _rows(self, exploited: frozenset[str]) -> list[_Row]:
        hidden = sorted(self._hidden(SuppressionTarget.ADVISORY))
        lowered = _levels(self.suppressions.lowered())
        parameters = {
            "hidden_ids": [target for target, _ in hidden],
            "hidden_servers": [server for _, server in hidden],
            "lowered_ids": [target for target, _, _ in lowered],
            "lowered_servers": [server for _, server, _ in lowered],
            "lowered_from": [level for _, _, level in lowered],
            "lowered_to": list(lowered.values()),
            "in_use": [kind.value for kind in ExposureKind if kind.in_use],
            "kev": sorted(exploited),
        }
        levels = list(Severity)
        with self.database.transaction() as connection:
            unnamed = [record for (record,) in connection.execute(_UNNAMED)]
        named = self._cves(unnamed)
        parameters |= {"named_ids": list(named), "named_cves": list(named.values())}
        with self.database.transaction() as connection:
            rows = connection.execute(_PACKAGES, parameters).fetchall()
        return [
            _Row(server, ecosystem, package, malicious, levels[level - 1] if level else None, *rest)
            for server, ecosystem, package, malicious, level, *rest in rows
        ]

    def _hidden(self, kind: SuppressionTarget) -> set[tuple[str, str]]:
        return {
            (each.target, server)
            for each in self.suppressions.in_force()
            if each.target_kind is kind
            for server in each.servers
        }


def _packages(rows: list[_Row]) -> list[PackageStanding]:
    grouped: dict[tuple[str, str], list[_Row]] = defaultdict(list)
    for row in rows:
        grouped[_key(row)].append(row)
    standings = [
        PackageStanding(
            package,
            family,
            any(row.malicious for row in found),
            highest_severity(row.severity for row in found),
            any(row.fixable for row in found),
            any(row.exploited for row in found),
            any(row.running for row in found),
            max(row.vulnerabilities for row in found),
            len({row.server for row in found}),
        )
        for (package, family), found in grouped.items()
    ]
    return sorted(
        standings,
        key=lambda p: (
            not p.malicious,
            not p.fixable,
            not p.exploited,
            severity_rank(p.severity),
            not p.running,
            -p.servers,
            p.package,
            p.family,
        ),
    )


def _key(row: _Row) -> tuple[str, str]:
    try:
        distro = isinstance(get_ecosystem(row.ecosystem), DistroEcosystem)
    except ValueError:  # NVD's names are of no package manager here.
        distro = False
    if not distro:
        return row.package, row.ecosystem.partition(":")[0]
    return (KERNEL if is_kernel(row.package) else row.package), ""


def _levels(lowered: Iterable[Suppression]) -> dict[tuple[str, str, int], int]:
    """What each vulnerability is lowered to, by server and the level the data gives it.

    The newest that applies to that level counts, as Suppression.lowers says.
    """
    levels: dict[tuple[str, str, int], int] = {}
    for each in lowered:  # newest first
        if each.severity is None or each.lowered_from is None:
            continue
        for rated in range(each.severity.level + 1, each.lowered_from.level + 1):
            for server in each.servers:
                levels.setdefault((each.target, server, rated), each.severity.level)
    return levels
