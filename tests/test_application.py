from pathlib import Path

import pytest

from agent.application import Application
from agent.servers import Server, ServerError


def test_scanning_needs_no_model(tmp_path):
    """The environment has no model keys here (CHK-05)."""
    app = Application(tmp_path)
    assert app.scanner.servers is app.scheduled_scan.servers is app.servers
    assert app.scanner.approvals is app.approvals


def test_server_is_not_saved_if_its_key_is_rejected(tmp_path, monkeypatch):
    def reject(path):
        raise ServerError("Other users can read the key")

    monkeypatch.setattr("agent.application.check_key_file", reject)
    app = Application(tmp_path)
    monkeypatch.setattr(app.servers, "add", lambda server: pytest.fail("saved"))
    with pytest.raises(ServerError, match="read the key"):
        app.register(Server("web1", "web1.internal", "scan", Path("/key"), "ssh-ed25519 AAAA"))
