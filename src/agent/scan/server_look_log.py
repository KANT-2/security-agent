from agent.scan.look_action import LookAction
from agent.snapshots import ServerChangeKind
from agent.storage import Database


class ServerLookLog:
    """What each scheduled scan did with each server, and why it collected one again (#209).

    Rows are only added, split by month. Only the kind of the reason is kept: no user, address or
    line of the server's logs (CHK-06).
    """

    def __init__(self, database: Database) -> None:
        self.database = database

    def add(self, server: str, action: LookAction, reason: ServerChangeKind | None = None) -> None:
        with self.database.transaction() as connection:
            connection.execute(
                "INSERT INTO server_looks (server, action, reason) VALUES (%s, %s, %s)",
                (server, action, reason),
            )
