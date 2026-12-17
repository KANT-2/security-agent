import sys

import pytest

from agent.settings import data_dir, database_app_role, database_owner_url, database_url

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
