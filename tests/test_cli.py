from unittest.mock import AsyncMock, create_autospec

import pytest

from agent import cli
from agent.access import HostKey, OperatingSystem
from agent.application import Application
from agent.results import UnknownError, UnknownReason


@pytest.fixture
def app(monkeypatch, tmp_path):
    monkeypatch.setenv("VULN_AGENT_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(cli, "load_dotenv", lambda path: None)
    app = Application(tmp_path)
    monkeypatch.setattr(cli, "Application", lambda data: app)
    return app


@pytest.fixture
def run(monkeypatch):
    def run(*arguments):
        monkeypatch.setattr("sys.argv", ["vuln-agent", *arguments])
        return cli.main()

    return run


@pytest.mark.parametrize(("answer", "code", "saved"), [("yes", 0, 1), ("no", 1, 0), ("", 1, 0)])
def test_server_is_registered_only_after_confirming_its_host_key(
    app, run, monkeypatch, capsys, answer, code, saved
):
    host_key = create_autospec(HostKey, instance=True, fingerprint="SHA256:abc", public_key="key")
    monkeypatch.setattr(cli.HostKey, "fetch", AsyncMock(return_value=host_key))
    monkeypatch.setattr("builtins.input", lambda prompt: answer)
    register = create_autospec(app.register)
    monkeypatch.setattr(app, "register", register)
    system = OperatingSystem("debian", "12", "Debian 12", "6.1.0")
    monkeypatch.setattr(app, "test_connection", AsyncMock(return_value=system))

    assert run("server", "add", "web1", "web1.internal", "--user", "scan", "--key", "/key") == code
    assert "SHA256:abc" in capsys.readouterr().out
    assert register.call_count == saved


def test_errors_are_printed_without_a_traceback(app, run, capsys):
    app.scanner.scan = AsyncMock(
        side_effect=UnknownError("web1", UnknownReason.CONNECTION_FAILED, "refused")
    )
    assert run("scan", "web1") == 1
    assert capsys.readouterr().err == "vuln-agent: Could not check web1: connection failed\n"


@pytest.mark.parametrize("value", ["", "data", "/nonexistent"])
def test_data_directory_must_exist_and_be_absolute(run, monkeypatch, capsys, value):
    monkeypatch.setattr(cli, "load_dotenv", lambda path: None)
    monkeypatch.setenv("VULN_AGENT_DATA_DIR", value)
    assert run("server", "list") == 1
    assert "Set VULN_AGENT_DATA_DIR" in capsys.readouterr().err


def test_scheduled_scan_accepts_only_known_channels(app, run, capsys):
    app.scheduled_scan.run = AsyncMock(return_value=[])
    assert run("scheduled-scan", "--notify", "email", "--notify", "slack") == 0
    app.scheduled_scan.run.assert_awaited_once_with(["email", "slack"])
    with pytest.raises(SystemExit):
        run("scheduled-scan", "--notify", "fax")
