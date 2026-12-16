"""Add the results of each server, suppressions and the notifications sent (#58).

Revision ID: 0007
Revises: 0006
"""

from alembic import context, op

from agent.storage import grant_log, partition_monthly

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None

NOTIFICATION_TABLES = ("notifications", "notification_items")


def upgrade() -> None:
    app = context.config.attributes["app_role"]
    # A result is never deleted. When it is gone from a complete report, `resolved_at` is set, and
    # if it comes back it is a new row (VUL-06). At most one row of a result is open at a time.
    # `server` is a name, not a reference: results outlive an unregistered server.
    op.execute("""
        CREATE TABLE findings (
            id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            server text NOT NULL,
            advisory_id text NOT NULL,
            ecosystem text NOT NULL,
            package text NOT NULL,
            location text NOT NULL,
            version text NOT NULL,
            fix text NOT NULL,
            fixed_version text,
            malicious boolean NOT NULL,
            collected_at timestamptz,
            first_seen timestamptz NOT NULL DEFAULT clock_timestamp(),
            last_seen timestamptz NOT NULL DEFAULT clock_timestamp(),
            resolved_at timestamptz
        )
    """)
    op.execute("""
        CREATE UNIQUE INDEX findings_open ON findings (server, advisory_id, ecosystem, package,
            location) WHERE resolved_at IS NULL
    """)
    # The app changes only what a later scan updates. Which result a row is, and when it was
    # first seen, never change, and a resolved row is final.
    op.execute(f"GRANT SELECT, INSERT ON findings TO {app}")
    op.execute(
        "GRANT UPDATE (version, fix, fixed_version, malicious, collected_at, last_seen,"
        f" resolved_at) ON findings TO {app}"
    )
    # A check has one open known verdict (ok or vulnerable) and may also have an open unknown one:
    # a check that could not run keeps its last verdict (CHK-04).
    op.execute("""
        CREATE TABLE check_results (
            id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            server text NOT NULL,
            "check" text NOT NULL,
            version integer NOT NULL,
            status text NOT NULL CHECK (status IN ('vulnerable', 'ok', 'unknown')),
            detail text NOT NULL,
            unknown_subject text,
            unknown_reason text,
            unknown_detail text,
            collected_at timestamptz,
            first_seen timestamptz NOT NULL DEFAULT clock_timestamp(),
            last_seen timestamptz NOT NULL DEFAULT clock_timestamp(),
            resolved_at timestamptz,
            CHECK ((status = 'unknown') = (unknown_reason IS NOT NULL))
        )
    """)
    op.execute("""
        CREATE UNIQUE INDEX check_results_open ON check_results (server, "check",
            (status = 'unknown')) WHERE resolved_at IS NULL
    """)
    op.execute(f"GRANT SELECT, INSERT ON check_results TO {app}")
    op.execute(
        "GRANT UPDATE (detail, unknown_subject, unknown_reason, unknown_detail, collected_at,"
        f" last_seen, resolved_at) ON check_results TO {app}"
    )
    op.execute("""
        CREATE FUNCTION agent_resolved_results_are_final() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF OLD.resolved_at IS NOT NULL THEN
                RAISE EXCEPTION 'A resolved result is not changed'
                    USING ERRCODE = 'integrity_constraint_violation';
            END IF;
            RETURN NEW;
        END
        $$
    """)
    for table in ("findings", "check_results"):
        op.execute(
            f"CREATE TRIGGER {table}_resolved_final BEFORE UPDATE ON {table}"
            " FOR EACH ROW EXECUTE FUNCTION agent_resolved_results_are_final()"
        )

    # Suppressions are kept forever (AGT-04). The app may only add them: the reason, expiry and who
    # made them cannot be changed, and a revocation is a row of its own.
    op.execute("""
        CREATE TABLE suppressions (
            id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            target_kind text NOT NULL CHECK (target_kind IN ('advisory', 'check')),
            target text NOT NULL CHECK (target <> ''),
            action text NOT NULL CHECK (action IN ('suppress', 'downgrade')),
            severity text,
            reason text NOT NULL CHECK (btrim(reason) <> ''),
            created_by bigint NOT NULL REFERENCES users (id),
            created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            expires_at timestamptz NOT NULL,
            CHECK (expires_at > created_at),
            CHECK ((action = 'downgrade') = (severity IS NOT NULL))
        )
    """)
    op.execute(grant_log("suppressions", app))
    # One row per server, never NULL for "every server": a server registered later is not
    # suppressed without the administrator deciding so.
    op.execute("""
        CREATE TABLE suppression_servers (
            suppression_id bigint NOT NULL REFERENCES suppressions (id),
            server text NOT NULL,
            PRIMARY KEY (suppression_id, server)
        )
    """)
    op.execute(grant_log("suppression_servers", app))
    # Only added, so a revoked suppression never comes back and who revoked it stays (AGT-04).
    op.execute("""
        CREATE TABLE suppression_revocations (
            suppression_id bigint PRIMARY KEY REFERENCES suppressions (id),
            revoked_by bigint NOT NULL REFERENCES users (id),
            revoked_at timestamptz NOT NULL DEFAULT clock_timestamp()
        )
    """)
    op.execute(grant_log("suppression_revocations", app))

    # What was sent where, and whether it arrived. No address, body or error message (OPS-02).
    op.execute("""
        CREATE TABLE notifications (
            id bigint GENERATED ALWAYS AS IDENTITY,
            sent_at timestamptz NOT NULL,
            channel text NOT NULL,
            outcome text NOT NULL CHECK (outcome IN ('sent', 'failed')),
            error_kind text NOT NULL,
            PRIMARY KEY (id, sent_at),
            CHECK ((outcome = 'failed') = (error_kind <> ''))
        ) PARTITION BY RANGE (sent_at)
    """)
    op.execute("""
        CREATE TABLE notification_items (
            notification_id bigint NOT NULL,
            sent_at timestamptz NOT NULL,
            seq integer NOT NULL,
            server text NOT NULL,
            item_kind text NOT NULL CHECK (item_kind IN ('finding', 'check', 'unknown')),
            item_key text NOT NULL,
            PRIMARY KEY (notification_id, sent_at, seq),
            FOREIGN KEY (notification_id, sent_at) REFERENCES notifications (id, sent_at)
        ) PARTITION BY RANGE (sent_at)
    """)
    for table in NOTIFICATION_TABLES:
        op.execute(partition_monthly(table))
        op.execute(grant_log(table, app))
    op.execute("SELECT agent_ensure_partitions()")


def downgrade() -> None:
    names = ", ".join(f"'{table}'" for table in NOTIFICATION_TABLES)
    op.execute(f"DELETE FROM partitioned_tables WHERE name IN ({names})")
    for table in (
        *reversed(NOTIFICATION_TABLES),
        "suppression_revocations",
        "suppression_servers",
        "suppressions",
        "check_results",
        "findings",
    ):
        op.execute(f"DROP TABLE {table}")
    op.execute("DROP FUNCTION agent_resolved_results_are_final()")
