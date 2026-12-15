import os
import secrets
import shutil
import socket
import subprocess
from dataclasses import dataclass
from pathlib import Path
from unittest.mock import create_autospec

import psycopg
import pytest
from dotenv import dotenv_values
from psycopg import sql
from psycopg.conninfo import make_conninfo

from agent.access import OperatingSystem, SshSession
from agent.servers import Server, ServerError, ServerStore
from agent.storage import Database, upgrade

# Keep test runs from being sent to LangSmith.
os.environ["LANGSMITH_TRACING"] = "false"

SETTINGS = dotenv_values(Path(__file__).parents[1] / ".env.example")


@pytest.fixture(autouse=True)
def no_settings(monkeypatch):
    """Keep the developer's environment from changing results or exposing real keys to tests."""
    for name in SETTINGS:
        if not name.startswith("LANGSMITH_"):
            monkeypatch.delenv(name, raising=False)


@pytest.fixture
def servers():
    """A server store with db1 and web1 registered."""
    registered = {
        name: Server(name, f"{name}.internal", "scan", Path("/keys/scan"), "ssh-ed25519 AAAA")
        for name in ("db1", "web1")
    }

    def get(name):
        if name not in registered:
            raise ServerError(f"Unknown server {name!r}")
        return registered[name]

    store = create_autospec(ServerStore, instance=True)
    store.get.side_effect = get
    store.all.return_value = list(registered.values())
    return store


@pytest.fixture
def system(monkeypatch):
    """What detecting the operating system returns. Set `return_value` or `side_effect`."""
    detect = create_autospec(OperatingSystem.detect)
    detect.return_value = OperatingSystem("debian", "12", "Debian 12", "6.1.0-21-amd64")
    monkeypatch.setattr(OperatingSystem, "detect", detect)
    return detect


@pytest.fixture
def open_session():
    session = create_autospec(SshSession, instance=True)
    session.__aenter__.return_value = session
    session.__aexit__.return_value = None
    return create_autospec(SshSession, return_value=session)


@dataclass(frozen=True)
class Postgres:
    """A database made for this test run, migrated to the latest version."""

    owner_url: str
    app_url: str
    app_role: str


@pytest.fixture(scope="session")
def postgres_admin(tmp_path_factory):
    """A connection string with the right to create roles and databases.

    TEST_DATABASE_URL if it is set, else a throwaway server started with initdb and pg_ctl. Tests
    that need a database fail rather than skip without one, because a skipped test here means an
    acceptance criterion that is not met yet.
    """
    if url := os.environ.get("TEST_DATABASE_URL"):
        yield url
        return
    if not (shutil.which("initdb") and shutil.which("pg_ctl")):
        pytest.fail("Database tests need TEST_DATABASE_URL, or initdb and pg_ctl on PATH")
    data = tmp_path_factory.mktemp("postgres")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    # Not captured: the server started by pg_ctl would keep a pipe open and the call would not end.
    quiet = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    subprocess.run(
        ["initdb", "-D", str(data), "-U", "postgres", "-A", "trust", "-E", "UTF8", "--no-locale"],
        check=True,
        **quiet,
    )
    options = f"-p {port} -c listen_addresses=127.0.0.1"
    subprocess.run(
        ["pg_ctl", "-D", str(data), "-o", options, "-l", str(data / "log.txt"), "-w", "start"],
        check=True,
        timeout=60,
        **quiet,
    )
    try:
        yield f"host=127.0.0.1 port={port} user=postgres dbname=postgres"
    finally:
        subprocess.run(["pg_ctl", "-D", str(data), "-m", "fast", "-w", "stop"], check=True, **quiet)


@pytest.fixture(scope="session")
def postgres(postgres_admin):
    """Roles and a database of their own, so runs on a shared server do not collide."""
    suffix = secrets.token_hex(4)
    owner, app, name = f"test_owner_{suffix}", f"test_app_{suffix}", f"test_agent_{suffix}"
    passwords = {role: secrets.token_urlsafe(16) for role in (owner, app)}
    with psycopg.connect(postgres_admin, autocommit=True) as admin:
        for role, password in passwords.items():
            admin.execute(
                sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                    sql.Identifier(role), sql.Literal(password)
                )
            )
        admin.execute(
            sql.SQL("CREATE DATABASE {} OWNER {}").format(
                sql.Identifier(name), sql.Identifier(owner)
            )
        )
    owner_url = make_conninfo(postgres_admin, user=owner, password=passwords[owner], dbname=name)
    app_url = make_conninfo(postgres_admin, user=app, password=passwords[app], dbname=name)
    # The public schema belongs to the bootstrap role; the owner needs to create tables in it.
    with psycopg.connect(make_conninfo(postgres_admin, dbname=name), autocommit=True) as admin:
        admin.execute(sql.SQL("ALTER SCHEMA public OWNER TO {}").format(sql.Identifier(owner)))
    upgrade(owner_url, app)
    try:
        yield Postgres(owner_url, app_url, app)
    finally:
        with psycopg.connect(postgres_admin, autocommit=True) as admin:
            admin.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(name)))
            for role in (app, owner):
                admin.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(role)))


@pytest.fixture
def database(postgres):
    """The database as the agent sees it: connected as the app role."""
    with Database(postgres.app_url, max_size=2) as database:
        yield database


@pytest.fixture
def empty_database(postgres):
    """Start with empty tables. Truncating needs the owner: the app role may not delete history."""
    with psycopg.connect(postgres.owner_url, autocommit=True) as owner:
        tables = owner.execute(
            "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace"
            " WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') AND NOT c.relispartition"
            " AND c.relname NOT IN ('alembic_version', 'partitioned_tables')"
        ).fetchall()
        names = sql.SQL(", ").join(sql.Identifier(name) for (name,) in tables)
        owner.execute(sql.SQL("TRUNCATE {} RESTART IDENTITY CASCADE").format(names))
