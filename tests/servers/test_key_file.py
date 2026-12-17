import os
import sys

import pytest

from agent.servers import ServerError, check_key_file

# Windows keeps no POSIX permission bits: every file reads as open to others there.
posix_only = pytest.mark.skipif(sys.platform == "win32", reason="No POSIX permissions on Windows")


@pytest.fixture
def key(tmp_path):
    path = tmp_path / "scan"
    path.write_text("not read by the check\n")
    path.chmod(0o600)
    return path


@pytest.mark.parametrize("mode", [0o640, 0o604, 0o620, 0o602, 0o610, 0o601, 0o644, 0o666])
def test_key_readable_by_others_is_rejected(key, mode):
    """Any permission for group or others raises ServerError."""
    key.chmod(mode)
    with pytest.raises(ServerError, match="chmod 600"):
        check_key_file(key)


@posix_only
@pytest.mark.parametrize("mode", [0o600, 0o400])
def test_key_only_its_owner_can_read_is_accepted(key, mode):
    key.chmod(mode)
    check_key_file(key)


def test_missing_key_or_a_directory_is_rejected(tmp_path):
    with pytest.raises(ServerError, match="no key file"):
        check_key_file(tmp_path / "missing")
    folder = tmp_path / "folder"
    folder.mkdir(mode=0o700)
    with pytest.raises(ServerError, match="not a file"):
        check_key_file(folder)


@posix_only
def test_key_the_agent_cannot_read_is_rejected(key, monkeypatch):
    # Owned by another account in practice; the mode alone cannot show it as an ordinary user.
    monkeypatch.setattr(os, "access", lambda path, mode: False)
    with pytest.raises(ServerError, match="cannot read"):
        check_key_file(key)


def test_message_never_holds_the_key(key):
    key.chmod(0o644)
    with pytest.raises(ServerError) as raised:
        check_key_file(key)
    assert "not read by the check" not in str(raised.value)
