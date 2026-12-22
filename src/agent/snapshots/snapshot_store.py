from datetime import date

from psycopg.types.json import Jsonb

from agent.access import OperatingSystem, ServerState
from agent.packages import InstalledPackage, Inventory, OutsidePackage, Package
from agent.probes import Value
from agent.results import Unknown, UnknownReason
from agent.snapshots.snapshot import Snapshot
from agent.storage import Database


class SnapshotStore:
    """Collected snapshots (CHK-06).

    Snapshots are only added, split by the month they were collected in. Nothing here deletes
    them. After 12 months (MONTHS_KEPT), `vuln-agent db upgrade` moves a month to the archive,
    unless it holds a registered server's latest snapshot (#120).
    """

    def __init__(self, database: Database) -> None:
        self.database = database

    def save(self, snapshot: Snapshot) -> None:
        """Keep a snapshot. Earlier snapshots of the server are kept too."""
        at = snapshot.collected_at
        system = snapshot.system
        state = snapshot.state
        with self.database.transaction() as connection:
            (snapshot_id,) = connection.execute(
                "INSERT INTO snapshots"
                " (collected_at, server, distro_id, release, label, running_kernel,"
                " installed_kernels, server_time, boot_id, packages_changed_at, binaries)"
                " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
                (
                    at,
                    snapshot.server,
                    *(
                        (system.distro_id, system.release, system.label, system.running_kernel)
                        if system
                        else (None, None, None, None)
                    ),
                    None if (kernels := snapshot.inventory.kernels) is None else list(kernels),
                    *(
                        (state.read_at, state.boot_id, state.packages_changed_at)
                        if state
                        else (None, None, None)
                    ),
                    _binaries(snapshot.inventory.binaries),
                ),
            ).fetchone()
            with connection.cursor() as cursor:
                cursor.executemany(
                    "INSERT INTO snapshot_packages"
                    " (snapshot_id, collected_at, seq, ecosystem, name, version, location)"
                    " VALUES (%s, %s, %s, %s, %s, %s, %s)",
                    [
                        (snapshot_id, at, seq, p.ecosystem, p.name, p.version, p.location)
                        for seq, p in enumerate(snapshot.inventory.packages)
                    ],
                )
                cursor.executemany(
                    "INSERT INTO snapshot_outside_packages"
                    " (snapshot_id, collected_at, seq, manager, name, version, origin)"
                    " VALUES (%s, %s, %s, %s, %s, %s, %s)",
                    [
                        (snapshot_id, at, seq, p.manager, p.name, p.version, p.origin)
                        for seq, p in enumerate(snapshot.inventory.outside)
                    ],
                )
                cursor.executemany(
                    "INSERT INTO snapshot_facts (snapshot_id, collected_at, fact, value)"
                    " VALUES (%s, %s, %s, %s)",
                    [
                        (snapshot_id, at, fact, Jsonb(value))
                        for fact, value in snapshot.facts.items()
                    ],
                )
                unknowns = [(None, u) for u in snapshot.inventory.unknowns]
                unknowns += list(snapshot.missing.items())
                cursor.executemany(
                    "INSERT INTO snapshot_unknowns"
                    " (snapshot_id, collected_at, seq, fact, subject, reason, detail)"
                    " VALUES (%s, %s, %s, %s, %s, %s, %s)",
                    [
                        (snapshot_id, at, seq, fact, u.subject, u.reason.value, u.detail)
                        for seq, (fact, u) in enumerate(unknowns)
                    ],
                )

    def latest_months(self) -> set[date]:
        """The months, by their first day, that hold a registered server's latest snapshot.

        They stay out of the archive (#120), so a server not collected for a long time can still
        be judged again on new advisories. The latest snapshot is the one latest() returns.
        """
        with self.database.transaction() as connection:
            rows = connection.execute(
                "SELECT DISTINCT date_trunc('month', latest)::date FROM ("
                " SELECT max(s.collected_at) AS latest"
                " FROM snapshots s JOIN servers v ON v.name = s.server"
                " WHERE s.collected_at >= v.registered_at GROUP BY s.server) l"
            ).fetchall()
        return {month for (month,) in rows}

    def latest(self, server: str) -> Snapshot | None:
        """Return the newest snapshot of a registered server, or None if there is none.

        Only snapshots collected since the server was registered count: a server registered
        again under the same name is judged on nothing its predecessor left.
        """
        with self.database.transaction() as connection:
            row = connection.execute(
                "SELECT s.id, s.collected_at, s.installed_kernels,"
                " s.server_time, s.boot_id, s.packages_changed_at,"
                " s.binaries, s.distro_id, s.release, s.label, s.running_kernel"
                " FROM snapshots s JOIN servers v ON v.name = s.server"
                " WHERE s.server = %s AND s.collected_at >= v.registered_at"
                " ORDER BY s.collected_at DESC, s.id DESC LIMIT 1",
                (server,),
            ).fetchone()
            if row is None:
                return None
            snapshot_id, at, kernels, server_time, boot_id, changed_at, binaries, *system = row
            key = (snapshot_id, at)
            packages = connection.execute(
                "SELECT ecosystem, name, version, location FROM snapshot_packages"
                " WHERE snapshot_id = %s AND collected_at = %s ORDER BY seq",
                key,
            ).fetchall()
            outside = connection.execute(
                "SELECT manager, name, version, origin FROM snapshot_outside_packages"
                " WHERE snapshot_id = %s AND collected_at = %s ORDER BY seq",
                key,
            ).fetchall()
            facts = connection.execute(
                "SELECT fact, value FROM snapshot_facts"
                " WHERE snapshot_id = %s AND collected_at = %s ORDER BY fact",
                key,
            ).fetchall()
            unknowns = connection.execute(
                "SELECT fact, subject, reason, detail FROM snapshot_unknowns"
                " WHERE snapshot_id = %s AND collected_at = %s ORDER BY seq",
                key,
            ).fetchall()
        inventory_unknowns = []
        missing = {}
        for fact, subject, reason, detail in unknowns:
            unknown = Unknown(subject, UnknownReason(reason), detail)
            if fact is None:
                inventory_unknowns.append(unknown)
            else:
                missing[fact] = unknown
        return Snapshot(
            server,
            at,
            OperatingSystem(*system) if system[0] is not None else None,
            Inventory(
                tuple(Package(*p) for p in packages),
                tuple(inventory_unknowns),
                tuple(kernels) if kernels is not None else None,
                tuple(OutsidePackage(*p) for p in outside),
                tuple(InstalledPackage(*p) for p in binaries) if binaries is not None else None,
            ),
            {fact: _value(value) for fact, value in facts},
            missing,
            ServerState(server_time, boot_id, changed_at)
            if server_time is not None and boot_id is not None
            else None,
        )


def _binaries(binaries: tuple[InstalledPackage, ...] | None) -> Jsonb | None:
    if binaries is None:
        return None
    return Jsonb([[each.source, each.name, each.version] for each in binaries])


def _value(value: object) -> Value:
    """JSON has no tuples: a fact with many values was saved as a list."""
    return tuple(value) if isinstance(value, list) else value
