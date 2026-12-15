from pathlib import Path

import pytest

from agent.servers import Server, ServerStore


@pytest.fixture(autouse=True)
def _clean(empty_database):
    pass


@pytest.fixture
def servers(database):
    return ServerStore(database)


@pytest.fixture
def web1():
    return Server(
        "web1", "10.0.0.5", "scan", Path("/keys/web1"), "ssh-ed25519 AAAA", 2222, ("/opt",)
    )
