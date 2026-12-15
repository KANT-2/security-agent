"""SQL that migrations use to give the app role what each kind of table needs.

The app role never owns tables. A state table, such as servers, may be changed. A log, such as
the use of root grants, may only be read and added to, so even a compromised agent cannot rewrite
history.
"""

from agent.settings import ROLE_NAME


def grant_state(table: str, role: str, *, delete: bool = True) -> str:
    """Let the app role read, add and change rows, and delete them unless `delete` is False.

    Rows that logs point to, such as users, are kept: pass delete=False for those.
    """
    privileges = "SELECT, INSERT, UPDATE" + (", DELETE" if delete else "")
    return f"GRANT {privileges} ON {_name(table)} TO {_name(role)}"


def grant_log(table: str, role: str) -> str:
    """Let the app role read and add rows only."""
    return f"GRANT SELECT, INSERT ON {_name(table)} TO {_name(role)}"


def partition_monthly(table: str) -> str:
    """Have agent_ensure_partitions create monthly partitions for a table partitioned by time.

    The table must be declared with PARTITION BY RANGE on a timestamptz column.
    """
    return f"INSERT INTO partitioned_tables (name) VALUES ('{_name(table)}')"


def _name(identifier: str) -> str:
    if not ROLE_NAME.fullmatch(identifier):
        raise ValueError(f"Not a plain identifier: {identifier!r}")
    return identifier
