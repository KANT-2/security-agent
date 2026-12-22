import asyncio
import gzip
import hashlib
import io
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import zipfile
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any, TypeVar
from unittest.mock import create_autospec

import asyncssh
import httpx
import psycopg
import pytest
from dotenv import dotenv_values
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessageChunk
from langchain_core.outputs import ChatGenerationChunk
from psycopg import sql
from psycopg.conninfo import make_conninfo

from agent.access import OperatingSystem, SshSession
from agent.access.commands import os_release
from agent.advisories import NvdStore
from agent.advisories.nvd_feed_file import NvdFeedFile
from agent.checks import CheckLanguage, InterpretedLanguage, Interpreter
from agent.models import PROVIDERS, ModelOption, ModelProvider
from agent.probes import FactCatalog
from agent.results import CheckResult, Status, UnknownError, UnknownReason
from agent.servers import Server, ServerError, ServerStore, check_key_file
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


class _OwnerBitsOnly(type(Path())):
    """A path whose group and other permission bits read as unset."""

    def stat(self, *, follow_symlinks=True):
        status = super().stat(follow_symlinks=follow_symlinks)
        return os.stat_result((status.st_mode & ~0o077, *status[1:]))


def empty_nvd(request: httpx.Request) -> httpx.Response:
    """NVD's feed server with every feed empty: tests never download the real files (#108)."""
    raw = b'{"vulnerabilities": []}'
    if request.url.path.endswith(".meta"):
        digest = hashlib.sha256(raw).hexdigest().upper()
        return httpx.Response(200, text=f"size:{len(raw)}\r\nsha256:{digest}\r\n")
    return httpx.Response(200, content=gzip.compress(raw))


@pytest.fixture(autouse=True)
def no_nvd_downloads(monkeypatch):
    """The app's NVD client answers from empty feeds. A test that needs records builds its own."""
    from agent import application
    from agent.advisories import KernelCveClient, NvdClient

    monkeypatch.setattr(application, "NvdClient", lambda: NvdClient(httpx.MockTransport(empty_nvd)))
    # Nor the kernel's CVE records, which only tell whether a vulnerable module runs (#99).
    missing = httpx.MockTransport(lambda request: httpx.Response(404))
    monkeypatch.setattr(application, "KernelCveClient", lambda: KernelCveClient(missing))


@pytest.fixture(autouse=True)
def keys_owned_on_windows(monkeypatch):
    """Windows keeps no POSIX permission bits, so every key file reads as open to others there.

    The key check would refuse every key, so on Windows it sees only the owner's bits. The server
    runs on Linux, where tests/servers/test_key_file.py checks the bits themselves.
    """
    if sys.platform != "win32":
        return

    def check(path: Path) -> None:
        check_key_file(_OwnerBitsOnly(path))

    monkeypatch.setattr("agent.application.check_key_file", check)
    monkeypatch.setattr("agent.cli.check_key_file", check)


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


@pytest.fixture
def add_model(monkeypatch):
    """Register a model that gives the listed replies. An exception is raised instead.

    The model's profile lists reasoning effort low and high. `add.sent` records the messages of
    each call, `add.efforts` its reasoning effort, `add.tools` the names of the tools offered and
    `add.created` the settings the model was created with, such as `timeout`. With
    `supports_effort` the provider also gives the effort of a task (ModelTask). With
    `structured_output` the profile says the model has it, and `add.formats` records the
    `response_format` of each call.
    """
    PROFILE = {"reasoning_effort_levels": ["low", "high"], "reasoning_effort_default": "low"}

    class Model(GenericFakeChatModel):
        def bind_tools(self, tools, **kwargs):
            # Keep the call settings, such as reasoning_effort, as real models do.
            return self.bind(offered=[getattr(tool, "name", tool) for tool in tools], **kwargs)

        def _generate(self, messages, *args, **kwargs):
            sent.append(messages)
            efforts.append(kwargs.get("reasoning_effort"))
            offered.append(kwargs.get("offered", []))
            formats.append(kwargs.get("response_format"))
            return super()._generate(messages, *args, **kwargs)

        def _stream(self, messages, stop=None, run_manager=None, **kwargs):
            # Like a provider: its thinking and the words first, then the tool calls and metadata in a last piece.
            [generation] = self._generate(messages, stop=stop, **kwargs).generations
            reply = generation.message
            for block in reply.content if isinstance(reply.content, list) else []:
                if block["type"] == "reasoning":
                    yield ChatGenerationChunk(message=AIMessageChunk([block], id=reply.id))
            for word in re.split(r"(\s)", reply.text) if reply.text else []:
                yield ChatGenerationChunk(message=AIMessageChunk(word, id=reply.id))
            calls = [
                {"name": c["name"], "args": json.dumps(c["args"]), "id": c["id"], "index": i}
                for i, c in enumerate(reply.tool_calls)
            ]
            last = AIMessageChunk(
                "",
                id=reply.id,
                tool_call_chunks=calls,
                response_metadata=reply.response_metadata,
                usage_metadata=reply.usage_metadata,
                chunk_position="last",
            )
            yield ChatGenerationChunk(message=last)

    class Provider(ModelProvider):
        destination = "test"

        def __init__(self, name, replies, supports_effort, structured_output):
            self.name = self.label = name
            self.replies = replies
            self.supports_effort = supports_effort
            self.profile = {**PROFILE, "structured_output": True} if structured_output else PROFILE

        def missing_setting(self):
            return None

        def models(self):
            return (ModelOption("model", self.name),)

        def create(self, model, **kwargs):
            created.append(kwargs)
            return Model(messages=self.replies, profile=self.profile)

        def effort_settings(self, model, effort):
            return {"reasoning_effort": effort.value} if self.supports_effort else {}

    sent = []
    efforts = []
    offered = []
    created = []
    formats = []

    class Replies:
        """The replies in turn. An exception is raised for its call, and the next call goes on."""

        def __init__(self, replies):
            self.replies = iter(replies)

        def __iter__(self):
            return self

        def __next__(self):
            reply = next(self.replies)
            if isinstance(reply, Exception):
                raise reply
            return reply

    def add(name, *replies, supports_effort=False, structured_output=False):
        provider = Provider(name, Replies(replies), supports_effort, structured_output)
        monkeypatch.setitem(PROVIDERS, name, provider)
        return f"{name}:model"

    add.sent = sent
    add.efforts = efforts
    add.tools = offered
    add.created = created
    add.formats = formats
    return add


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
def old_partitions(postgres):
    """Make partitions for months before those agent_ensure_partitions makes, and remove them after.

    make(table, months_ago) makes the partition of `table` for the month that many months before
    this one, in UTC, and returns its first day. Make a table's partitions before those of the
    tables pointing to it. Afterwards the rows of those tables are truncated and the partitions,
    attached or archived, are dropped, the last made first.
    """
    made: list[tuple[str, str]] = []

    def owner() -> psycopg.Connection:
        return psycopg.connect(postgres.owner_url, autocommit=True, options="-c TimeZone=UTC")

    def make(table: str, months_ago: int) -> date:
        with owner() as connection:
            row = connection.execute(
                "SELECT date_trunc('month', now()) - make_interval(months => %s)", (months_ago,)
            ).fetchone()
            start = row[0]
            name = f"{table}_y{start:%Y}m{start:%m}"
            connection.execute(
                sql.SQL(
                    "CREATE TABLE {} PARTITION OF {} FOR VALUES FROM ({}) TO ({} + interval '1 month')"
                ).format(
                    sql.Identifier(name),
                    sql.Identifier(table),
                    sql.Literal(start),
                    sql.Literal(start),
                )
            )
        made.append((table, name))
        return start.date()

    yield make
    with owner() as connection:
        tables = [
            table
            for table in dict.fromkeys(table for table, _ in made)
            if connection.execute("SELECT to_regclass(%s)", (f"public.{table}",)).fetchone()[0]
        ]
        if tables:
            names = sql.SQL(", ").join(sql.Identifier(table) for table in tables)
            connection.execute(sql.SQL("TRUNCATE {} CASCADE").format(names))
        for table, name in reversed(made):
            attached = connection.execute(
                "SELECT FROM pg_inherits WHERE inhrelid = to_regclass(%s)", (f"public.{name}",)
            ).fetchone()
            if attached is not None:
                connection.execute(
                    sql.SQL("ALTER TABLE {} DETACH PARTITION {}").format(
                        sql.Identifier(table), sql.Identifier(name)
                    )
                )
            connection.execute(
                sql.SQL("DROP TABLE IF EXISTS {}, {}").format(
                    sql.Identifier("public", name), sql.Identifier("archive", name)
                )
            )


@pytest.fixture
def empty_database(postgres):
    """Start with empty tables. Truncating needs the owner: the app role may not delete history.

    What the migrations record about themselves stays.
    """
    with psycopg.connect(postgres.owner_url, autocommit=True) as owner:
        tables = owner.execute(
            "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace"
            " WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') AND NOT c.relispartition"
            " AND c.relname NOT IN ('alembic_version', 'checkpoint_migrations', 'partitioned_tables')"
        ).fetchall()
        names = sql.SQL(", ").join(sql.Identifier(name) for (name,) in tables)
        owner.execute(sql.SQL("TRUNCATE {} RESTART IDENTITY CASCADE").format(names))


DEBIAN = """PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
NAME="Debian GNU/Linux"
VERSION_ID="12"
ID=debian
"""

T = TypeVar("T")

# What the test SSH server answers to a command: its exit code and output, or None to never answer.
# The exit code and output of a command, and what it writes to stderr if anything.
Answer = tuple[int, str] | tuple[int, str, str] | None


@dataclass
class SshLab:
    """An SSH server on this computer, started for one test: never a real server.

    It authorizes `authorized` (the registered key by default), answers the commands in
    `answers`, and records every connection, login attempt and command it sees. It runs in a
    thread of its own, so the code under test may use any event loop, such as a TestClient's.
    """

    root: Path
    host_key: asyncssh.SSHKey
    key_path: Path
    authorized: list[asyncssh.SSHKey]
    answers: dict[str, Answer] = field(default_factory=dict)
    password_only: bool = False
    connections: int = 0
    attempts: list[tuple[str, str]] = field(default_factory=list)
    commands: list[str] = field(default_factory=list)

    @property
    def public_key(self) -> str:
        return self.host_key.export_public_key("openssh").decode().strip()

    @contextmanager
    def serving(self) -> Iterator[Server]:
        """Run the server, and give a registration of it."""
        loop = asyncio.new_event_loop()
        thread = threading.Thread(target=loop.run_forever, daemon=True)
        thread.start()

        async def start() -> asyncssh.SSHAcceptor:
            return await asyncssh.create_server(
                lambda: _Handler(self),
                "127.0.0.1",
                0,
                server_host_keys=[self.host_key],
                process_factory=self._answer,
            )

        listener = asyncio.run_coroutine_threadsafe(start(), loop).result(timeout=10)
        port = listener.sockets[0].getsockname()[1]
        try:
            yield Server("web1", "127.0.0.1", "scan", self.key_path, self.public_key, port)
        finally:

            async def stop() -> None:
                listener.close()
                await listener.wait_closed()
                tasks = asyncio.all_tasks() - {asyncio.current_task()}
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)

            asyncio.run_coroutine_threadsafe(stop(), loop).result(timeout=10)
            loop.call_soon_threadsafe(loop.stop)
            thread.join(timeout=10)
            loop.close()

    def run(self, body: Callable[[Server], Awaitable[T]]) -> T:
        """Run `body` with a registration of the server while it runs."""
        with self.serving() as server:
            return asyncio.run(body(server))

    def new_key(self, name: str) -> tuple[asyncssh.SSHKey, Path]:
        """A key pair, written as `name` with mode 600."""
        key = asyncssh.generate_private_key("ssh-ed25519")
        path = self.root / name
        key.write_private_key(path)
        path.chmod(0o600)
        return key, path

    async def _answer(self, process: asyncssh.SSHServerProcess) -> None:
        self.commands.append(process.command or "")
        answer = self.answers.get(process.command or "", (127, ""))
        if answer is None:
            await asyncio.Event().wait()
        code, output, *error = answer
        process.stdout.write(output)
        if error:
            process.stderr.write(error[0])
        process.exit(code)


class _Handler(asyncssh.SSHServer):
    def __init__(self, lab: SshLab) -> None:
        self.lab = lab

    def connection_made(self, connection: asyncssh.SSHServerConnection) -> None:
        self.lab.connections += 1

    def begin_auth(self, username: str) -> bool:
        self.lab.attempts.append(("begin", username))
        return True

    def public_key_auth_supported(self) -> bool:
        return not self.lab.password_only

    def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        self.lab.attempts.append(("publickey", key.get_fingerprint("sha256")))
        fingerprints = {k.get_fingerprint("sha256") for k in self.lab.authorized}
        return key.get_fingerprint("sha256") in fingerprints

    def password_auth_supported(self) -> bool:
        return self.lab.password_only

    def validate_password(self, username: str, password: str) -> bool:
        self.lab.attempts.append(("password", username))
        return False

    def kbdint_auth_supported(self) -> bool:
        return self.lab.password_only


@pytest.fixture
def new_lab():
    """Make an SSH server for the test with its key in a folder, answering the os-release command
    as Debian 12."""

    def make(folder: Path) -> SshLab:
        folder.mkdir(exist_ok=True)
        host_key = asyncssh.generate_private_key("ssh-ed25519")
        lab = SshLab(folder, host_key, folder / "unused", [])
        key, lab.key_path = lab.new_key("scan")
        lab.authorized.append(key)
        lab.answers[str(os_release())] = (0, "6.1.0-21-amd64\n" + DEBIAN)
        return lab

    return make


@pytest.fixture
def lab(tmp_path, new_lab):
    """One such server, for tests that need no more."""
    return new_lab(tmp_path)


@dataclass
class OpenSsh:
    """OpenSSH's sshd on this computer, run by the user running the tests: never a real server.

    Unlike the lab, it is a real SSH server: commands run in this computer's shell, on its files,
    as that user. It accepts the lines of `authorized_keys`, at first only the documented one:
    `restrict` and the agent's key. Its sessions find `bin` first on PATH, and there a sudo that
    refuses everything, as on a server without the agent's sudo rules (SRV-03): even where the user
    may run sudo, nothing runs as root. A test may put a stand-in in its place.
    """

    folder: Path
    key_path: Path
    host_key: str
    port: int
    user: str
    sshd: str

    @property
    def authorized_keys(self) -> Path:
        return self.folder / "authorized_keys"

    @property
    def bin(self) -> Path:
        """Where the server's sessions look for programs first."""
        return self.folder / "bin"

    def server(self, **changes: Any) -> Server:
        """A registration of it, as `vuln-agent server add` would make."""
        server = Server("web1", "127.0.0.1", self.user, self.key_path, self.host_key, self.port)
        return replace(server, **changes)

    async def run(self, command: str) -> str:
        """What a command prints in a session of this server, for tests to look around."""
        host = asyncssh.import_public_key(self.host_key)
        async with asyncssh.connect(
            "127.0.0.1",
            self.port,
            username=self.user,
            client_keys=[str(self.key_path)],
            known_hosts=([host], [], []),
            agent_path=None,
        ) as connection:
            return (await connection.run(command)).stdout

    def settings(self, extra: str = "") -> str:
        """What `sshd -T` prints for this server's configuration with `extra` lines at its end.

        It runs as the user running the tests, who owns this server's host key: on a real server
        only root can read the host keys, so it runs there through a sudo rule (CHK-01).
        """
        config = self.folder / "settings_config"
        config.write_text((self.folder / "sshd_config").read_text() + extra)
        result = subprocess.run(
            [self.sshd, "-T", "-f", str(config)], capture_output=True, text=True, check=False
        )
        assert result.returncode == 0, result.stderr
        return result.stdout


# The sudo of the OpenSSH test server: it refuses as sudo does for a command no rule allows.
OPENSSH_SUDO = """#!/bin/sh
echo "sudo: a password is required" >&2
exit 1
"""


@pytest.fixture
def openssh(tmp_path):
    """Run OpenSSH's sshd for the test. Linux only: the commands are those of a Linux server.

    Without sshd the test fails rather than skips, as database tests do without Postgres.
    """
    if sys.platform != "linux":
        pytest.skip("The OpenSSH test server runs this computer's commands: Linux only")
    import pwd

    path = os.pathsep.join(("/usr/sbin", "/usr/local/sbin", os.environ.get("PATH", "")))
    sshd = shutil.which("sshd", path=path)
    if sshd is None:
        pytest.fail("These tests need OpenSSH's sshd, as in the openssh-server package")
    folder = tmp_path / "sshd"
    folder.mkdir()
    host = asyncssh.generate_private_key("ssh-ed25519")
    host.write_private_key(folder / "host")
    key = asyncssh.generate_private_key("ssh-ed25519")
    key.write_private_key(folder / "scan")
    for name in ("host", "scan"):
        (folder / name).chmod(0o600)
    agent_key = key.export_public_key("openssh").decode().strip()
    (folder / "authorized_keys").write_text(f"restrict {agent_key}\n")
    # sudo as it answers without a rule. This computer's own sudo is never reached.
    (folder / "bin").mkdir()
    (folder / "bin" / "sudo").write_text(OPENSSH_SUDO)
    (folder / "bin" / "sudo").chmod(0o755)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    (folder / "sshd_config").write_text(
        f"Port {port}\n"
        "ListenAddress 127.0.0.1\n"
        f"HostKey {folder / 'host'}\n"
        f"PidFile {folder / 'sshd.pid'}\n"
        f"AuthorizedKeysFile {folder / 'authorized_keys'}\n"
        "StrictModes no\n"
        "PasswordAuthentication no\n"
        "KbdInteractiveAuthentication no\n"
        "LogLevel VERBOSE\n"
        f"SetEnv PATH={folder / 'bin'}:/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin\n"
    )
    log = folder / "sshd.log"
    with log.open("w") as output:
        process = subprocess.Popen(
            [sshd, "-D", "-e", "-f", str(folder / "sshd_config")],
            stdout=output,
            stderr=subprocess.STDOUT,
        )
    try:
        deadline = time.monotonic() + 10
        while True:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                if process.poll() is not None or time.monotonic() > deadline:
                    pytest.fail(f"sshd did not start:\n{log.read_text()[-2000:]}")
                time.sleep(0.05)
        host_key = host.export_public_key("openssh").decode().strip()
        user = pwd.getpwuid(os.getuid()).pw_name
        server = OpenSsh(folder, folder / "scan", host_key, port, user, sshd)
        found = asyncio.run(server.run("command -v sudo")).strip()
        assert found == str(folder / "bin" / "sudo"), f"the sessions would run {found}"
        yield server
    finally:
        process.terminate()
        process.wait(timeout=10)


# When records of the fake OSV last changed, unless a test changes them.
LONG_AGO = datetime(2026, 1, 1, tzinfo=UTC)


@dataclass
class FakeOsv:
    """OSV's download bucket for one test: never the real one.

    It serves each ecosystem's all.zip, modified_id.csv and single records from `records`, and
    records every request. Paths in `failing` answer 500.
    """

    records: dict[str, dict[str, dict[str, Any]]] = field(default_factory=dict)
    modified: dict[str, dict[str, datetime]] = field(default_factory=dict)
    failing: set[str] = field(default_factory=set)
    requests: list[httpx.Request] = field(default_factory=list)

    def add(self, ecosystem: str, record: dict[str, Any], modified: datetime = LONG_AGO) -> None:
        self.records.setdefault(ecosystem, {})[record["id"]] = record
        self.modified.setdefault(ecosystem, {})[record["id"]] = modified

    def change(self, ecosystem: str, record: dict[str, Any]) -> None:
        """Add or change a record now, as OSV does when a source updates it."""
        self.add(ecosystem, record, datetime.now(UTC))

    @staticmethod
    def record(
        record_id: str,
        ecosystem: str,
        package: str,
        fixed: str | None = None,
        introduced: str = "0",
        **fields: Any,
    ) -> dict[str, Any]:
        """An OSV record that affects one package from `introduced` up to `fixed`."""
        events: list[dict[str, str]] = [{"introduced": introduced}]
        if fixed is not None:
            events.append({"fixed": fixed})
        affected = {
            "package": {"ecosystem": ecosystem, "name": package},
            "ranges": [{"type": "ECOSYSTEM", "events": events}],
        }
        return {"id": record_id, "affected": [affected], **fields}

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self._answer)

    def paths(self) -> list[str]:
        return [request.url.path for request in self.requests]

    def _answer(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path.lstrip("/")
        if path in self.failing:
            return httpx.Response(500)
        ecosystem, _, name = path.partition("/")
        records = self.records.get(ecosystem, {})
        if name == "all.zip":
            archive = io.BytesIO()
            with zipfile.ZipFile(archive, "w") as files:
                for record_id, record in records.items():
                    files.writestr(f"{record_id}.json", json.dumps(record))
            return httpx.Response(200, content=archive.getvalue())
        if name == "modified_id.csv":
            changes = sorted(self.modified.get(ecosystem, {}).items(), key=lambda c: c[1])
            lines = [f"{when:%Y-%m-%dT%H:%M:%S.%f}123Z,{rid}" for rid, when in reversed(changes)]
            return httpx.Response(200, text="".join(f"{line}\n" for line in lines))
        record = records.get(name.removesuffix(".json"))
        return httpx.Response(404) if record is None else httpx.Response(200, json=record)


@pytest.fixture
def osv():
    return FakeOsv()


class FactLanguage(CheckLanguage):
    """A stand-in for the check language, for tests of what is around it (CHK-03).

    A check is `fact == value`: VULNERABLE if the fact's repr is the value, else OK. So a value
    read back as another type (1 for True, a list for a tuple) changes the verdict. A missing fact
    raises UnknownError with the reason it is missing. `fact < value` compares the fact with a
    number, and a fact that is not one raises a TypeError whose message holds its value, as a
    faulty language might.
    """

    def validate(self, source, facts):
        pass

    def verify(self, check, examples):
        pass

    def evaluate(self, check, snapshot):
        fact, operator, expected = check.source.partition(" == ")
        if not operator:
            fact, _, expected = check.source.partition(" < ")
        if fact not in snapshot.facts:
            missing = snapshot.missing.get(fact)
            raise UnknownError(fact, missing.reason if missing else UnknownReason.NOT_COLLECTED)
        value = snapshot.facts[fact]
        if not operator and not isinstance(value, int):
            raise TypeError(f"{value!r} is not a number")
        vulnerable = repr(value) == expected if operator else value < int(expected)
        status = Status.VULNERABLE if vulnerable else Status.OK
        return CheckResult(snapshot.server, check.name, status, version=check.version)


@pytest.fixture(scope="session")
def interpreter():
    """The check language's interpreter. Tests that need it are skipped where it is not built."""
    built = Interpreter()
    if not built.built:
        pytest.skip("CHK-03: the check interpreter is not built (lake build in check-language)")
    return built


@pytest.fixture
def language(interpreter):
    """Make the real check language over a catalog of the given entries."""

    def make(*specs) -> InterpretedLanguage:
        catalog = create_autospec(FactCatalog, instance=True)
        catalog.all.return_value = list(specs)
        return InterpretedLanguage(interpreter, catalog)

    return make


@pytest.fixture
def fact_language():
    return FactLanguage()


NGINX_CPE = "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"


@pytest.fixture
def nvd_store(tmp_path):
    """Makes an NvdStore that holds records of nginx (f5:nginx, every version), as a download
    would leave them (#108). Each record is given as (CVE id, published, description)."""

    def make(*cves: tuple[str, str, str]) -> NvdStore:
        records = [
            {
                "cve": {
                    "id": cve_id,
                    "published": published,
                    "lastModified": "2026-12-01T00:00:00.000",
                    "vulnStatus": "Analyzed",
                    "descriptions": [{"lang": "en", "value": description}],
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "operator": "OR",
                                    "negate": False,
                                    "cpeMatch": [{"vulnerable": True, "criteria": NGINX_CPE}],
                                }
                            ]
                        }
                    ],
                }
            }
            for cve_id, published, description in cves
        ]
        store = NvdStore(tmp_path / "nvd.db")
        path = tmp_path / "nvdcve-2.0-2026.json.gz"
        path.write_bytes(gzip.compress(json.dumps({"vulnerabilities": records}).encode()))
        store.write([NvdFeedFile("2026", "0" * 64, path)], datetime.now(UTC), wipe=False)
        return store

    return make
