from pathlib import Path
from unittest.mock import create_autospec

import pytest

from agent.access import OperatingSystem, RootGrantStore, SshSession
from agent.advisories import AdvisoryMatcher, AdvisoryUpdater
from agent.checks import CheckLanguage
from agent.results import ServerReport
from agent.scan import Scanner
from agent.servers import ApprovalStore, Server, ServerError, ServerStore


@pytest.fixture
def servers():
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
def scanner(servers, open_session):
    """A scanner with everything around it replaced. No server is approved."""
    approvals = create_autospec(ApprovalStore, instance=True)
    approvals.is_approved.return_value = False
    matcher = create_autospec(AdvisoryMatcher, instance=True)
    matcher.match.side_effect = lambda server, found: ServerReport(server, unknowns=found.unknowns)
    return Scanner(
        servers,
        approvals,
        create_autospec(RootGrantStore, instance=True),
        create_autospec(AdvisoryUpdater, instance=True),
        matcher,
        create_autospec(CheckLanguage, instance=True),
        open_session,
    )
