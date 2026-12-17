import stat
import sys

import asyncssh
import pytest

from agent.access import KeyFolder

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="No POSIX permissions on Windows")


@pytest.fixture
def keys(tmp_path):
    return KeyFolder(tmp_path / "keys")


def _mode(path):
    return stat.S_IMODE(path.stat().st_mode)


@posix_only
def test_key_is_an_ed25519_key_only_the_agent_can_read(keys, tmp_path):
    """SRV-01: the key is new, and only the agent's account can read it or its folder."""
    path = keys.create("web1")
    assert path.parent == tmp_path / "keys"
    assert (_mode(path), _mode(path.parent)) == (0o600, 0o700)
    key = asyncssh.read_private_key(path)
    assert key.algorithm == b"ssh-ed25519"
    public = key.export_public_key("openssh").decode().strip()
    assert keys.authorized_key(path) == f"restrict {public}"
    assert public.endswith(" vuln-agent")


@posix_only
def test_folder_others_could_open_is_closed(keys, tmp_path):
    (tmp_path / "keys").mkdir(mode=0o755)
    (tmp_path / "keys").chmod(0o755)
    keys.create("web1")
    assert _mode(tmp_path / "keys") == 0o700


def test_each_key_is_new(keys):
    """A key left from an earlier registration of the same name is never reused."""
    first, second = keys.create("web1"), keys.create("web1")
    assert first != second
    assert keys.authorized_key(first) != keys.authorized_key(second)


@pytest.mark.parametrize("name", ["", ".", "..", "../web1", "a/b", ".hidden"])
def test_name_that_is_no_file_name_is_refused(keys, tmp_path, name):
    with pytest.raises(ValueError, match="cannot name a key file"):
        keys.create(name)
    assert not (tmp_path / "keys").exists()


def test_name_with_dots_keeps_its_public_half_apart(keys):
    path = keys.create("web1.prod")
    assert path.name.startswith("web1.prod-")
    assert path.with_name(path.name + ".pub").exists()


def test_key_given_by_path_is_not_the_folders(keys, tmp_path):
    """A key from the command line is shown no public line and never deleted."""
    given = tmp_path / "scan"
    given.write_text("not read")
    given.with_name("scan.pub").write_text("ssh-ed25519 AAAA given")
    assert not keys.owns(given)
    assert keys.authorized_key(given) is None
    keys.remove(given)
    assert given.exists() and given.with_name("scan.pub").exists()


def test_removed_key_is_gone_with_its_public_half(keys):
    path = keys.create("web1")
    keys.remove(path)
    assert list(path.parent.iterdir()) == []
    keys.remove(path)


def test_key_without_its_public_half_shows_no_line(keys):
    path = keys.create("web1")
    path.with_name(path.name + ".pub").unlink()
    assert keys.owns(path)
    assert keys.authorized_key(path) is None
