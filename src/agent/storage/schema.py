"""Bring the database's tables up to date with the migrations in the repository's migrations/."""

from pathlib import Path

from alembic import command
from alembic.config import Config

MIGRATIONS = Path(__file__).resolve().parents[3] / "migrations"


def upgrade(owner_url: str, app_role: str, revision: str = "head") -> None:
    """Apply the migrations up to `revision`, connecting as the role that owns the tables.

    Tables are granted to `app_role`, which must already exist.
    """
    config = Config()
    config.set_main_option("script_location", str(MIGRATIONS))
    config.attributes["owner_url"] = owner_url
    config.attributes["app_role"] = app_role
    command.upgrade(config, revision)
