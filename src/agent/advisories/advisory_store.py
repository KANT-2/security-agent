import asyncio
import json
import sqlite3
from collections.abc import AsyncIterator, Collection
from contextlib import closing
from datetime import datetime
from pathlib import Path
from time import monotonic

from agent.advisories.advisory import Advisory
from agent.advisories.advisory_error import AdvisoryError
from agent.advisories.affected_range import AffectedRange
from agent.ecosystems import get_ecosystem
from agent.results import Severity

# Rows inserted at once.
INSERT_BATCH = 1000
# How long a write waits for another process that is writing.
LOCK_TIMEOUT_SECONDS = 120.0
LOCK_RETRY_SECONDS = 0.2
# What the records of a release hold. 1: their publication date (AGT-05, 2026-12-20). 2: their severity
# (#39, 2026-12-22). A release
# downloaded in full before it is downloaded in full again: changes alone would leave the
# records that did not change without a date.
FORMAT = 2

_SCHEMA = (
    (
        "CREATE TABLE IF NOT EXISTS releases (ecosystem TEXT PRIMARY KEY, updated_at TEXT NOT NULL,"
        " format INTEGER NOT NULL DEFAULT 0)"
    ),
    (
        "CREATE TABLE IF NOT EXISTS advisories ("
        " ecosystem TEXT NOT NULL, id TEXT NOT NULL, osv_ecosystem TEXT NOT NULL,"
        " package TEXT NOT NULL, data TEXT NOT NULL)"
    ),
    "CREATE INDEX IF NOT EXISTS advisories_package ON advisories (ecosystem, package)",
    "CREATE INDEX IF NOT EXISTS advisories_id ON advisories (ecosystem, id)",
)


class AdvisoryStore:
    """Vulnerability data on disk. An interrupted write leaves the earlier data intact (VUL-01).

    Data is kept by release, as packages name it: Debian:12, or Red Hat:enterprise_linux:9 for
    all of its repositories (see Ecosystem.release). Records of other releases are not kept.
    Withdrawn records are never kept.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self._ready = False

    async def replace(
        self, ecosystem: str, advisories: AsyncIterator[Advisory], updated_at: datetime
    ) -> None:
        """Replace all data of an ecosystem."""
        await self.replace_releases([ecosystem], advisories, updated_at)

    async def merge(
        self, ecosystem: str, advisories: AsyncIterator[Advisory], updated_at: datetime
    ) -> None:
        """Add or overwrite changed records and delete withdrawn ones."""
        await self.merge_releases([ecosystem], advisories, updated_at)

    async def replace_releases(
        self,
        releases: Collection[str],
        advisories: AsyncIterator[Advisory],
        updated_at: datetime,
    ) -> None:
        """Replace all data of several releases from one download, such as all.zip."""
        await self._write(set(releases), advisories, updated_at, replace=True)

    async def merge_releases(
        self,
        releases: Collection[str],
        advisories: AsyncIterator[Advisory],
        updated_at: datetime,
    ) -> None:
        """Bring several releases up to date with changed records.

        Each record seen replaces what the releases had of it, so a record that no longer affects
        a release, or was withdrawn, is dropped from it.
        """
        await self._write(set(releases), advisories, updated_at, replace=False)

    def updated_at(self, ecosystem: str) -> datetime | None:
        """When the ecosystem was last updated, or None if it was never downloaded."""
        with self._read() as connection:
            row = connection.execute(
                "SELECT updated_at FROM releases WHERE ecosystem = ?", (ecosystem,)
            ).fetchone()
        return datetime.fromisoformat(row[0]) if row else None

    def changes_since(self, ecosystem: str) -> datetime | None:
        """When the release was last brought up to date, if changes alone can update it now.

        None when it has to be downloaded in full: it never was, or its records were kept in
        an earlier format, such as without their publication date.
        """
        with self._read() as connection:
            row = connection.execute(
                "SELECT updated_at FROM releases WHERE ecosystem = ? AND format >= ?",
                (ecosystem, FORMAT),
            ).fetchone()
        return datetime.fromisoformat(row[0]) if row else None

    def count(self, ecosystem: str) -> int:
        """How many advisories an ecosystem has. 0 for a release OSV has no data for."""
        with self._read() as connection:
            row = connection.execute(
                "SELECT COUNT(*) FROM advisories WHERE ecosystem = ?", (ecosystem,)
            ).fetchone()
        return int(row[0])

    def find(self, ecosystem: str, package: str) -> list[Advisory]:
        """The advisories of a package, in the order of their ids (AGT-03).

        Packages are kept under the name their Ecosystem normalizes them to, so give `package`
        normalized: PyPI's Django is found as django.
        """
        with self._read() as connection:
            rows = connection.execute(
                "SELECT id, osv_ecosystem, data FROM advisories"
                " WHERE ecosystem = ? AND package = ? ORDER BY id, osv_ecosystem, data",
                (ecosystem, package),
            ).fetchall()
        return [
            _advisory(record, osv_ecosystem, package, data) for record, osv_ecosystem, data in rows
        ]

    def package_names(self, ecosystem: str) -> list[str]:
        """The names of every package an ecosystem has records of, in order, each once.

        One query that reads the package index alone, not the records: Maven's ten thousand or so
        names take milliseconds.
        """
        with self._read() as connection:
            rows = connection.execute(
                "SELECT DISTINCT package FROM advisories WHERE ecosystem = ? ORDER BY package",
                (ecosystem,),
            ).fetchall()
        return [row[0] for row in rows]

    def names(self, record: str) -> bool:
        """Whether a record kept has this id, or names it as an alias, in any release.

        It reads every record until one does, so it is for a question asked now and then.
        """
        # The quotes find it as a whole text in the JSON; only a match is then read as JSON.
        with self._read() as connection:
            row = connection.execute(
                "SELECT 1 FROM advisories WHERE id = ? OR (instr(data, ?) > 0 AND EXISTS"
                " (SELECT 1 FROM json_each(data, '$.aliases') WHERE value = ?)) LIMIT 1",
                (record, json.dumps(record), record),
            ).fetchone()
        return row is not None

    async def _write(
        self,
        releases: set[str],
        advisories: AsyncIterator[Advisory],
        updated_at: datetime,
        *,
        replace: bool,
    ) -> None:
        iterator = aiter(advisories)
        # Wait for the first record before locking, as downloads take long.
        advisory = await anext(iterator, None)
        try:
            connection = self._connect()
        except sqlite3.Error as error:
            raise AdvisoryError(_unsaved(error)) from None
        try:
            await _begin(connection)
            if replace:
                connection.executemany(
                    "DELETE FROM advisories WHERE ecosystem = ?", [(r,) for r in releases]
                )
            seen: set[str] = set()
            rows: list[tuple[str, str, str, str, str]] = []
            while advisory is not None:
                if not replace and advisory.id not in seen:
                    seen.add(advisory.id)
                    connection.executemany(
                        "DELETE FROM advisories WHERE ecosystem = ? AND id = ?",
                        [(release, advisory.id) for release in releases],
                    )
                release = _release(advisory)
                if release in releases and not advisory.withdrawn:
                    rows.append(_row(release, advisory))
                    if len(rows) >= INSERT_BATCH:
                        _insert(connection, rows)
                        rows.clear()
                advisory = await anext(iterator, None)
            _insert(connection, rows)
            # Changes keep the format the release was downloaded in full with.
            format = FORMAT if replace else 0
            connection.executemany(
                "INSERT INTO releases (ecosystem, updated_at, format) VALUES (?, ?, ?)"
                " ON CONFLICT (ecosystem) DO UPDATE SET updated_at = excluded.updated_at,"
                " format = max(releases.format, excluded.format)",
                [(release, updated_at.isoformat(), format) for release in releases],
            )
            connection.execute("COMMIT")
        except sqlite3.Error as error:
            _rollback(connection)
            raise AdvisoryError(_unsaved(error)) from None
        except BaseException:
            _rollback(connection)
            raise
        finally:
            connection.close()

    def _connect(self) -> sqlite3.Connection:
        if not self._ready:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.path, timeout=LOCK_TIMEOUT_SECONDS, isolation_level=None)
        if not self._ready:
            # Readers are not blocked while an update writes.
            connection.execute("PRAGMA journal_mode = WAL")
            for statement in _SCHEMA:
                connection.execute(statement)
            columns = {row[1] for row in connection.execute("PRAGMA table_info(releases)")}
            if "format" not in columns:
                # Kept before formats: its releases are downloaded in full once more.
                connection.execute(
                    "ALTER TABLE releases ADD COLUMN format INTEGER NOT NULL DEFAULT 0"
                )
            self._ready = True
        return connection

    def _read(self) -> closing[sqlite3.Connection]:
        """A connection for one query, closed at the end of the with block."""
        return closing(self._connect())


def _release(advisory: Advisory) -> str | None:
    try:
        return get_ecosystem(advisory.ecosystem).release(advisory.ecosystem)
    except ValueError:
        return None


def _row(release: str, advisory: Advisory) -> tuple[str, str, str, str, str]:
    data = {
        "ranges": [[r.introduced, r.fixed, r.last_affected] for r in advisory.ranges],
        "versions": list(advisory.versions),
        "aliases": list(advisory.aliases),
        "summary": advisory.summary,
        "malicious": advisory.malicious,
        "published": advisory.published.isoformat() if advisory.published else None,
    }
    if advisory.releases:
        data["releases"] = list(advisory.releases)
    if advisory.severity:
        data["severity"] = advisory.severity
    package = get_ecosystem(advisory.ecosystem).normalize(advisory.package)
    return release, advisory.id, advisory.ecosystem, package, json.dumps(data)


def _advisory(record: str, osv_ecosystem: str, package: str, data: str) -> Advisory:
    fields = json.loads(data)
    return Advisory(
        record,
        osv_ecosystem,
        package,
        tuple(AffectedRange(*bounds) for bounds in fields["ranges"]),
        tuple(fields["versions"]),
        tuple(fields["aliases"]),
        fields["summary"],
        fields["malicious"],
        published=_published(fields.get("published")),
        releases=tuple(fields.get("releases", ())),
        severity=Severity(fields["severity"]) if fields.get("severity") else None,
    )


def _published(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


async def _begin(connection: sqlite3.Connection) -> None:
    """Start a write once no other process is writing.

    SQLite would wait inside the call, and everything else in the web server with it, so it is
    told not to, and asked again.
    """
    connection.execute("PRAGMA busy_timeout = 0")
    deadline = monotonic() + LOCK_TIMEOUT_SECONDS
    while True:
        try:
            connection.execute("BEGIN IMMEDIATE")
            break
        except sqlite3.OperationalError as error:
            if error.sqlite_errorcode != sqlite3.SQLITE_BUSY or monotonic() >= deadline:
                raise
        await asyncio.sleep(LOCK_RETRY_SECONDS)
    connection.execute(f"PRAGMA busy_timeout = {int(LOCK_TIMEOUT_SECONDS * 1000)}")


def _insert(connection: sqlite3.Connection, rows: list[tuple[str, str, str, str, str]]) -> None:
    connection.executemany(
        "INSERT INTO advisories (ecosystem, id, osv_ecosystem, package, data)"
        " VALUES (?, ?, ?, ?, ?)",
        rows,
    )


def _rollback(connection: sqlite3.Connection) -> None:
    if connection.in_transaction:
        connection.execute("ROLLBACK")


def _unsaved(error: sqlite3.Error) -> str:
    return f"The vulnerability data could not be saved ({type(error).__name__})"
