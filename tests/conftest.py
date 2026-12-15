import os
from pathlib import Path
from unittest.mock import create_autospec

import pytest
from dotenv import dotenv_values

from agent.access import OperatingSystem, SshSession
from agent.servers import Server, ServerError, ServerStore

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
