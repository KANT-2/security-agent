import psycopg

from agent.access.root_decision import RootDecision
from agent.access.root_request import RootRequest
from agent.storage import Database

# The decision in force for a request: the latest one made since the server was registered.
CURRENT = """
    SELECT g.id, g.decision, EXISTS (SELECT FROM root_grant_spent s WHERE s.grant_id = g.id)
    FROM root_grants g JOIN servers v ON v.name = g.server
    WHERE g.server = %s AND g.fact = %s AND g.path = %s AND g.decided_at >= v.registered_at
    ORDER BY g.id DESC
    LIMIT 1
"""


class RootGrantStore:
    """The user's decisions about reading files as root, with a history of their use (SRV-05).

    Decisions and uses are only ever added. A server registered again under the same name starts
    with no decisions.
    """

    def __init__(self, database: Database) -> None:
        self.database = database

    def decide(
        self, request: RootRequest, decision: RootDecision, *, actor: int | None = None
    ) -> None:
        """Record a decision. It replaces earlier ones for the same server, fact and path."""
        with self.database.transaction() as connection:
            connection.execute(
                "INSERT INTO root_grants (server, fact, path, decision, decided_by)"
                " VALUES (%s, %s, %s, %s, %s)",
                (request.server, request.fact, request.path, decision.value, actor),
            )

    def decision(self, request: RootRequest) -> RootDecision | None:
        """The decision in force, or None if the user has to be asked.

        A ONCE decision that was used is spent, so the user is asked again. A DENY stays until
        the user decides again.
        """
        with self.database.transaction() as connection:
            row = connection.execute(
                CURRENT, (request.server, request.fact, request.path)
            ).fetchone()
        if row is None:
            return None
        _, decision, spent = row
        return None if decision == RootDecision.ONCE and spent else RootDecision(decision)

    def use(self, request: RootRequest, *, scheduled: bool) -> bool:
        """Return whether the file may be read now, and record the use.

        ONCE is spent by this call. Scheduled scans may only use ALWAYS.
        """
        with self.database.transaction() as connection:
            row = connection.execute(
                CURRENT, (request.server, request.fact, request.path)
            ).fetchone()
            grant_id, decision, spent = row if row else (None, None, False)
            allowed = decision == RootDecision.ALWAYS
            if decision == RootDecision.ONCE and not scheduled and not spent:
                allowed = _spend(connection, grant_id)
            connection.execute(
                "INSERT INTO root_grant_uses (grant_id, server, fact, path, scheduled, allowed)"
                " VALUES (%s, %s, %s, %s, %s, %s)",
                (grant_id, request.server, request.fact, request.path, scheduled, allowed),
            )
        return allowed


def _spend(connection: psycopg.Connection, grant_id: int) -> bool:
    """Spend a ONCE decision. False if another use spent it first."""
    with connection.transaction():
        try:
            connection.execute("INSERT INTO root_grant_spent (grant_id) VALUES (%s)", (grant_id,))
        except psycopg.errors.UniqueViolation:
            return False
    return True
