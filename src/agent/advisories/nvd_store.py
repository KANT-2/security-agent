import json
import sqlite3
from collections.abc import Iterable
from contextlib import closing
from datetime import datetime
from pathlib import Path

from agent.advisories.advisory_error import AdvisoryError
from agent.advisories.nvd_configuration import NvdConfiguration
from agent.advisories.nvd_cpe_match import NvdCpeMatch
from agent.advisories.nvd_feed import read_records
from agent.advisories.nvd_feed_file import NvdFeedFile
from agent.advisories.nvd_node import NvdNode
from agent.advisories.nvd_record import NvdRecord
from agent.results import Severity

# How long a write waits for another process that is writing.
LOCK_TIMEOUT_SECONDS = 120.0
# What the kept records hold. 2: their severity (#39). Data kept in another format is downloaded
# in full again.
FORMAT = 2

_SCHEMA = (
    (
        "CREATE TABLE IF NOT EXISTS nvd_state (only INTEGER PRIMARY KEY CHECK (only = 1),"
        " updated_at TEXT NOT NULL, format INTEGER NOT NULL)"
    ),
    "CREATE TABLE IF NOT EXISTS nvd_feeds (name TEXT PRIMARY KEY, sha256 TEXT NOT NULL)",
    (
        "CREATE TABLE IF NOT EXISTS nvd_cves (id TEXT PRIMARY KEY, last_modified TEXT NOT NULL,"
        " data TEXT)"
    ),
    (
        "CREATE TABLE IF NOT EXISTS nvd_products (id TEXT NOT NULL, vendor TEXT NOT NULL,"
        " product TEXT NOT NULL)"
    ),
    "CREATE INDEX IF NOT EXISTS nvd_products_product ON nvd_products (vendor, product)",
    "CREATE INDEX IF NOT EXISTS nvd_products_id ON nvd_products (id)",
)


class NvdStore:
    """NVD records on disk, in nvd.db (#108).

    It is public data that can be downloaded again. Only records with an application CPE are
    kept, all of them, so that adding a product to the reviewed table needs no new download
    (#108, decision 7). One write is one transaction: an interrupted one leaves the earlier data.
    The first one takes minutes and keeps the file locked, so the OSV data, which every scan
    writes, is in another file.
    Of two copies of a record, the one NVD modified later wins, whichever file it came from.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self._ready = False

    def state(self) -> tuple[datetime, int] | None:
        """When the data was last brought up to date, and its format; None if never."""
        with self._read() as connection:
            row = connection.execute("SELECT updated_at, format FROM nvd_state").fetchone()
        return (datetime.fromisoformat(row[0]), row[1]) if row else None

    def feed_hashes(self) -> dict[str, str]:
        """The SHA-256 of each feed file written, by feed name."""
        with self._read() as connection:
            return dict(connection.execute("SELECT name, sha256 FROM nvd_feeds").fetchall())

    def count(self) -> int:
        """How many records are kept."""
        with self._read() as connection:
            return connection.execute(
                "SELECT count(*) FROM nvd_cves WHERE data IS NOT NULL"
            ).fetchone()[0]

    def names(self, record: str) -> bool:
        """Whether a record of this id is kept."""
        with self._read() as connection:
            row = connection.execute(
                "SELECT 1 FROM nvd_cves WHERE id = ? AND data IS NOT NULL", (record,)
            ).fetchone()
        return row is not None

    def get(self, record: str) -> NvdRecord | None:
        """The kept record of this id, or None if none is kept (AGT-05, #108)."""
        with self._read() as connection:
            row = connection.execute(
                "SELECT id, last_modified, data FROM nvd_cves WHERE id = ? AND data IS NOT NULL",
                (record,),
            ).fetchone()
        return None if row is None else _record(*row)

    def find(self, vendor: str, product: str) -> list[NvdRecord]:
        """The kept records with a vulnerable application CPE of this vendor and product."""
        with self._read() as connection:
            rows = connection.execute(
                "SELECT c.id, c.last_modified, c.data FROM nvd_cves c"
                " WHERE c.id IN (SELECT id FROM nvd_products WHERE vendor = ? AND product = ?)"
                " ORDER BY c.id",
                (vendor, product),
            ).fetchall()
        return [_record(record, modified, data) for record, modified, data in rows]

    def write(self, files: Iterable[NvdFeedFile], updated_at: datetime, *, wipe: bool) -> None:
        """Merge the records of downloaded files, and note when the data was brought up to date.

        `wipe` drops everything kept first, for data kept in an earlier format. Raises
        AdvisoryError if a file cannot be read or the data cannot be saved; nothing is then kept
        of this write. It reads whole files, so call it away from the event loop.
        """
        try:
            connection = self._connect()
        except sqlite3.Error as error:
            raise AdvisoryError(_unsaved(error)) from None
        try:
            connection.execute("BEGIN IMMEDIATE")
            if wipe:
                for table in ("nvd_products", "nvd_cves", "nvd_feeds"):
                    connection.execute(f"DELETE FROM {table}")
            for file in files:
                for record in read_records(file.name, file.path):
                    _merge(connection, record)
                connection.execute(
                    "INSERT INTO nvd_feeds (name, sha256) VALUES (?, ?)"
                    " ON CONFLICT (name) DO UPDATE SET sha256 = excluded.sha256",
                    (file.name, file.sha256),
                )
            connection.execute(
                "INSERT INTO nvd_state (only, updated_at, format) VALUES (1, ?, ?)"
                " ON CONFLICT (only) DO UPDATE SET updated_at = excluded.updated_at,"
                " format = excluded.format",
                (updated_at.isoformat(), FORMAT),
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
            self._ready = True
        return connection

    def _read(self) -> closing[sqlite3.Connection]:
        """A connection for one query, closed at the end of the with block."""
        return closing(self._connect())


def _merge(connection: sqlite3.Connection, record: NvdRecord) -> None:
    """Keep this copy of a record unless a later one is kept already."""
    row = connection.execute(
        "SELECT last_modified FROM nvd_cves WHERE id = ?", (record.id,)
    ).fetchone()
    if row is not None and row[0] >= record.last_modified:
        return
    data = _data(record) if record.kept else None
    connection.execute(
        "INSERT INTO nvd_cves (id, last_modified, data) VALUES (?, ?, ?)"
        " ON CONFLICT (id) DO UPDATE SET last_modified = excluded.last_modified,"
        " data = excluded.data",
        (record.id, record.last_modified, data),
    )
    connection.execute("DELETE FROM nvd_products WHERE id = ?", (record.id,))
    if data is not None:
        connection.executemany(
            "INSERT INTO nvd_products (id, vendor, product) VALUES (?, ?, ?)",
            [(record.id, vendor, product) for vendor, product in sorted(record.products)],
        )


def _data(record: NvdRecord) -> str:
    return json.dumps(
        {
            "published": record.published,
            "description": record.description,
            "severity": record.severity,
            "configurations": [
                [
                    c.operator,
                    c.negate,
                    [
                        [
                            n.operator,
                            n.negate,
                            [
                                [
                                    m.criteria,
                                    m.vulnerable,
                                    m.start_including,
                                    m.start_excluding,
                                    m.end_including,
                                    m.end_excluding,
                                ]
                                for m in n.matches
                            ],
                        ]
                        for n in c.nodes
                    ],
                ]
                for c in record.configurations
            ],
        },
        ensure_ascii=False,
        separators=(",", ":"),
    )


def _record(record: str, last_modified: str, data: str) -> NvdRecord:
    fields = json.loads(data)
    return NvdRecord(
        record,
        last_modified,
        fields["published"],
        fields["description"],
        configurations=tuple(
            NvdConfiguration(
                operator,
                negate,
                tuple(
                    NvdNode(
                        node_operator,
                        node_negate,
                        tuple(NvdCpeMatch(*match) for match in matches),
                    )
                    for node_operator, node_negate, matches in nodes
                ),
            )
            for operator, negate, nodes in fields["configurations"]
        ),
        # Data kept in the earlier format has none until it is downloaded again.
        severity=Severity(fields["severity"]) if fields.get("severity") else None,
    )


def _rollback(connection: sqlite3.Connection) -> None:
    if connection.in_transaction:
        connection.execute("ROLLBACK")


def _unsaved(error: sqlite3.Error) -> str:
    return f"The NVD data could not be saved ({type(error).__name__})"
