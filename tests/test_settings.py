import sys

import pytest

from agent.settings import (
    data_dir,
    database_app_role,
    database_owner_url,
    database_url,
    scan_channels,
    scan_hours,
    task_model,
    task_timeout,
)

# Windows keeps no POSIX permission bits: the server runs on Linux.
posix_only = pytest.mark.skipif(sys.platform == "win32", reason="No POSIX permissions on Windows")


@posix_only
def test_missing_data_directory_is_created_for_this_account_only(tmp_path, monkeypatch):
    path = tmp_path / "parent" / "data"
    monkeypatch.setenv("VULN_AGENT_DATA_DIR", str(path))
    assert data_dir() == path
    assert path.stat().st_mode & 0o777 == 0o700


@posix_only
def test_existing_data_directory_is_left_unchanged(tmp_path, monkeypatch):
    tmp_path.chmod(0o750)
    (tmp_path / "agent.db").write_text("data")
    monkeypatch.setenv("VULN_AGENT_DATA_DIR", str(tmp_path))
    assert data_dir() == tmp_path
    assert tmp_path.stat().st_mode & 0o777 == 0o750
    assert (tmp_path / "agent.db").read_text() == "data"


def test_path_that_cannot_be_a_directory_is_rejected(tmp_path, monkeypatch):
    file = tmp_path / "file"
    file.touch()
    for path in (file, file / "data"):
        monkeypatch.setenv("VULN_AGENT_DATA_DIR", str(path))
        with pytest.raises(ValueError, match="Could not create VULN_AGENT_DATA_DIR"):
            data_dir()


@pytest.mark.parametrize(
    ("read", "name"), [(database_url, "DATABASE_URL"), (database_owner_url, "DATABASE_OWNER_URL")]
)
def test_missing_database_url_is_named(read, name):
    with pytest.raises(ValueError, match=f"Set {name}"):
        read()


def test_app_role_has_a_default_and_must_be_plain(monkeypatch):
    assert database_app_role() == "vuln_agent_app"
    monkeypatch.setenv("DATABASE_APP_ROLE", "app; DROP TABLE servers")
    with pytest.raises(ValueError, match="DATABASE_APP_ROLE"):
        database_app_role()


def test_tasks_have_no_model_or_timeout_unless_set(monkeypatch):
    assert task_model() is None
    assert task_timeout() is None
    monkeypatch.setenv("VULN_AGENT_TASK_MODEL", "anthropic:claude-haiku-5-5")
    monkeypatch.setenv("VULN_AGENT_TASK_TIMEOUT", "30")
    assert task_model() == "anthropic:claude-haiku-5-5"
    assert task_timeout() == 30


@pytest.mark.parametrize("value", ["soon", "0", "-5", "nan"])
def test_task_timeout_must_be_positive_seconds(monkeypatch, value):
    monkeypatch.setenv("VULN_AGENT_TASK_TIMEOUT", value)
    with pytest.raises(ValueError, match="VULN_AGENT_TASK_TIMEOUT"):
        task_timeout()


def test_scheduled_scans_run_every_three_hours_unless_set(monkeypatch):
    """OPS-01: 3 hours, which VULN_AGENT_SCAN_HOURS changes."""
    monkeypatch.delenv("VULN_AGENT_SCAN_HOURS", raising=False)
    assert scan_hours() == 3.0
    monkeypatch.setenv("VULN_AGENT_SCAN_HOURS", "0.5")
    assert scan_hours() == 0.5


@pytest.mark.parametrize("value", ["0", "-1", "three", "nan"])
def test_scan_hours_must_be_positive(monkeypatch, value):
    monkeypatch.setenv("VULN_AGENT_SCAN_HOURS", value)
    with pytest.raises(ValueError, match="VULN_AGENT_SCAN_HOURS"):
        scan_hours()


def test_scan_channels_are_named_with_commas(monkeypatch):
    monkeypatch.delenv("VULN_AGENT_SCAN_NOTIFY", raising=False)
    assert scan_channels() == []
    monkeypatch.setenv("VULN_AGENT_SCAN_NOTIFY", " email, slack ,,")
    assert scan_channels() == ["email", "slack"]
