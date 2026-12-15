"""Run migrations as the role that owns the tables.

`vuln-agent db upgrade` passes the connection string and the app role in config.attributes. The
alembic command reads them from DATABASE_OWNER_URL and DATABASE_APP_ROLE instead.
"""

import psycopg
from alembic import context
from dotenv import find_dotenv, load_dotenv
from sqlalchemy import create_engine, pool

from agent.settings import database_app_role, database_owner_url

config = context.config
if "owner_url" not in config.attributes:
    load_dotenv(find_dotenv(usecwd=True))
    config.attributes["owner_url"] = database_owner_url()
    config.attributes["app_role"] = database_app_role()

url = config.attributes["owner_url"]
# A creator accepts every libpq format of the connection string, and keeps it out of the URL
# SQLAlchemy would show in errors.
engine = create_engine(
    "postgresql+psycopg://",
    creator=lambda: psycopg.connect(url, options="-c TimeZone=UTC"),
    poolclass=pool.NullPool,
)

with engine.connect() as connection:
    context.configure(connection=connection, transaction_per_migration=True)
    with context.begin_transaction():
        context.run_migrations()
