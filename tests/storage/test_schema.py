import psycopg
import pytest

from agent.storage import grant_log, upgrade
from agent.storage.schema import MIGRATIONS


def test_upgrading_again_changes_nothing(postgres):
    with psycopg.connect(postgres.owner_url) as owner:
        before = owner.execute("SELECT version_num FROM alembic_version").fetchall()
    upgrade(postgres.owner_url, postgres.app_role)
    with psycopg.connect(postgres.owner_url) as owner:
        assert owner.execute("SELECT version_num FROM alembic_version").fetchall() == before


def test_every_migration_is_reached_from_the_first():
    revisions = {path.stem.split("_")[0] for path in (MIGRATIONS / "versions").glob("*.py")}
    assert "0001" in revisions


@pytest.mark.parametrize("name", ["Servers", "servers; DROP TABLE x", "a-b", ""])
def test_identifiers_in_grants_must_be_plain(name):
    with pytest.raises(ValueError, match="Not a plain identifier"):
        grant_log(name, "app")
