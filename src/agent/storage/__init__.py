"""The Postgres database shared by the agent and the web server.

Migrations are in migrations/ at the top of the repository. Each store keeps its own tables and
gets a Database to reach them. Connection strings never go into messages or logs.
"""

from agent.storage.database import Database
from agent.storage.database_error import DatabaseError
from agent.storage.postgres_checkpointer import PostgresCheckpointer
from agent.storage.privileges import grant_log, grant_state, partition_monthly
from agent.storage.retention import ARCHIVE_SCHEMA, MONTHS_KEPT, archive_partitions
from agent.storage.schema import upgrade
from agent.storage.storable_text import storable_text

__all__ = [
    "ARCHIVE_SCHEMA",
    "MONTHS_KEPT",
    "Database",
    "DatabaseError",
    "PostgresCheckpointer",
    "archive_partitions",
    "grant_log",
    "grant_state",
    "partition_monthly",
    "storable_text",
    "upgrade",
]
