"""Check the app role and add monthly partitions for logs.

Revision ID: 0001
Revises:
"""

from alembic import context, op

from agent.settings import ROLE_NAME

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    app = context.config.attributes["app_role"]
    if not ROLE_NAME.fullmatch(app):
        raise ValueError("The app role must be lowercase letters, digits and underscores")
    op.execute(f"""
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{app}') THEN
                RAISE EXCEPTION 'Create the app role {app} before migrating';
            END IF;
        END
        $$
    """)
    op.execute(f"GRANT USAGE ON SCHEMA public TO {app}")

    # The tables partitioned by month. Migrations add theirs with partition_monthly().
    op.execute("CREATE TABLE partitioned_tables (name text PRIMARY KEY)")

    # Runs with the owner's rights, so the app role can add partitions without owning tables.
    # It only ever creates the previous, the current and the next months: the app cannot make
    # partitions for arbitrary dates.
    op.execute("""
        CREATE FUNCTION agent_ensure_partitions(months_ahead integer DEFAULT 2)
        RETURNS integer
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        SET TimeZone = 'UTC'
        AS $$
        DECLARE
            parent text;
            first_month date := (date_trunc('month', now()) - interval '1 month')::date;
            last_month date := (date_trunc('month', now()) + make_interval(months => months_ahead))::date;
            month date;
            partition text;
            created integer := 0;
        BEGIN
            IF months_ahead < 0 OR months_ahead > 12 THEN
                RAISE EXCEPTION 'months_ahead must be between 0 and 12';
            END IF;
            FOR parent IN SELECT name FROM partitioned_tables ORDER BY name LOOP
                month := first_month;
                WHILE month <= last_month LOOP
                    partition := format('%s_y%sm%s', parent, to_char(month, 'YYYY'), to_char(month, 'MM'));
                    IF to_regclass(format('public.%I', partition)) IS NULL THEN
                        EXECUTE format(
                            'CREATE TABLE public.%I PARTITION OF public.%I FOR VALUES FROM (%L) TO (%L)',
                            partition, parent, month::timestamptz, (month + interval '1 month')::timestamptz
                        );
                        created := created + 1;
                    END IF;
                    month := (month + interval '1 month')::date;
                END LOOP;
            END LOOP;
            RETURN created;
        END
        $$
    """)
    op.execute("REVOKE ALL ON FUNCTION agent_ensure_partitions(integer) FROM PUBLIC")
    op.execute(f"GRANT EXECUTE ON FUNCTION agent_ensure_partitions(integer) TO {app}")


def downgrade() -> None:
    app = context.config.attributes["app_role"]
    op.execute("DROP FUNCTION agent_ensure_partitions(integer)")
    op.execute("DROP TABLE partitioned_tables")
    op.execute(f"REVOKE USAGE ON SCHEMA public FROM {app}")
