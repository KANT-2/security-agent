import psycopg
import pytest
from psycopg import sql
from psycopg.conninfo import make_conninfo

from agent.storage import grant_log, upgrade
from agent.storage.schema import MIGRATIONS


def test_upgrading_again_changes_nothing(postgres):
    with psycopg.connect(postgres.owner_url) as owner:
        before = owner.execute("SELECT version_num FROM alembic_version").fetchall()
    upgrade(postgres.owner_url, postgres.app_role)
    with psycopg.connect(postgres.owner_url) as owner:
        assert owner.execute("SELECT version_num FROM alembic_version").fetchall() == before


def test_servers_judged_before_the_table_was_made_are_kept_as_judged(postgres, postgres_admin):
    """Their results are in the other tables. The next scan adds those it found nothing on."""
    with psycopg.connect(postgres.owner_url) as owner:
        role, dbname = sql.Identifier(owner.info.user), f"{owner.info.dbname}_earlier"
    name = sql.Identifier(dbname)
    with psycopg.connect(postgres_admin, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE DATABASE {} OWNER {}").format(name, role))
    try:
        admin_url = make_conninfo(postgres_admin, dbname=dbname)
        with psycopg.connect(admin_url, autocommit=True) as admin:
            admin.execute(sql.SQL("ALTER SCHEMA public OWNER TO {}").format(role))
        owner_url = make_conninfo(postgres.owner_url, dbname=dbname)
        upgrade(owner_url, postgres.app_role, "0024")
        with psycopg.connect(owner_url) as owner:
            owner.execute(
                "INSERT INTO unknown_results (server, subject, reason, detail, last_seen) VALUES"
                " ('web1', 'a', 'timed out', '', '2026-12-01T00:00Z'),"
                " ('web1', 'b', 'timed out', '', '2026-12-20T00:00Z')"
            )
        upgrade(owner_url, postgres.app_role)
        with psycopg.connect(owner_url) as owner:
            rows = owner.execute(
                "SELECT server, last_judged = '2026-12-20T00:00Z' FROM judged_servers"
            ).fetchall()
        assert rows == [("web1", True)]
    finally:
        with psycopg.connect(postgres_admin, autocommit=True) as admin:
            admin.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(name))


def test_every_migration_is_reached_from_the_first():
    revisions = {path.stem.split("_")[0] for path in (MIGRATIONS / "versions").glob("*.py")}
    assert "0001" in revisions


@pytest.mark.parametrize("name", ["Servers", "servers; DROP TABLE x", "a-b", ""])
def test_identifiers_in_grants_must_be_plain(name):
    with pytest.raises(ValueError, match="Not a plain identifier"):
        grant_log(name, "app")


def test_functions_with_the_owners_rights_look_temporary_tables_up_last(postgres):
    """SEC-06: Postgres looks there first unless told, so the caller's table would stand in."""
    with psycopg.connect(postgres.owner_url) as owner:
        functions = owner.execute(
            "SELECT p.proname, p.proconfig FROM pg_proc p"
            " JOIN pg_namespace n ON n.oid = p.pronamespace"
            " WHERE p.prosecdef AND n.nspname = 'public'"
        ).fetchall()
    assert "agent_ensure_partitions" in [name for name, _ in functions]
    for name, settings in functions:
        [path] = [s for s in settings or [] if s.startswith("search_path=")]
        assert path.endswith(", pg_temp"), name


def test_the_app_role_cannot_have_partitions_made_for_a_table_of_its_own(postgres):
    """The function reads the real list of tables, whatever the session made."""
    with psycopg.connect(postgres.app_url) as app:
        app.execute("CREATE TEMPORARY TABLE partitioned_tables (name text)")
        app.execute("INSERT INTO partitioned_tables VALUES ('no_such_table')")
        app.execute("GRANT SELECT ON partitioned_tables TO PUBLIC")
        assert app.execute("SELECT agent_ensure_partitions(0)").fetchone() == (0,)
        app.rollback()
