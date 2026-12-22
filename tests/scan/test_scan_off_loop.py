"""A scan runs on the web server's event loop, so it may not wait there for the database."""

import asyncio
import traceback

import asyncssh
import pytest

from agent.application import Application
from agent.scan import ScheduledScan
from agent.servers import Server
from agent.storage import Database

HOST_KEY = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode().strip()


@pytest.fixture
def on_loop(monkeypatch):
    """Where the database was used on a running event loop."""
    places = []
    real = Database.transaction

    def watched(self):
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            pass
        else:
            frames = traceback.extract_stack()
            places.append([f.name for f in frames if "/agent/" in f.filename][-4:])
        return real(self)

    monkeypatch.setattr(Database, "transaction", watched)
    return places


@pytest.fixture
def application(tmp_path, database, empty_database):
    key = tmp_path / "key"
    key.touch(mode=0o600)
    application = Application(tmp_path, database)
    # Nothing listens there: the snapshot says so, and is kept and judged like any other.
    application.servers.add(Server("web1", "127.0.0.1", "scanner", key, HOST_KEY, port=1))
    return application


@pytest.mark.parametrize("work", ["scan", "collect_now", "refresh", "reevaluate"])
def test_a_scan_never_waits_for_the_database_on_the_loop(application, on_loop, work):
    scanner = application.scanner
    asyncio.run(getattr(scanner, work)("web1" if work == "collect_now" else ["web1"]))
    assert on_loop == []


def test_telling_the_results_does_not_either(application, on_loop):
    scan = ScheduledScan(
        application.servers,
        application.scanner,
        application.reports,
        suppressions=application.suppressions,
    )

    async def tell():
        await scan.tell(await application.scanner.refresh(["web1"]), [])

    asyncio.run(tell())
    assert on_loop == []
