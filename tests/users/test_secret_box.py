"""WEB-01: authenticator app secrets are sealed with a key kept apart from the database."""

import stat
import time

import pytest

from agent.users import SecretBox, UserError


def test_the_key_is_made_once_and_only_the_agent_reads_it(tmp_path):
    box = SecretBox(tmp_path / "otp.key")
    sealed = box.seal(b"secret")
    assert b"secret" not in sealed
    assert stat.S_IMODE((tmp_path / "otp.key").stat().st_mode) == 0o600
    # Another process reads the same key.
    assert SecretBox(tmp_path / "otp.key").unseal(sealed) == b"secret"


def test_a_secret_sealed_with_another_key_cannot_be_read(tmp_path):
    sealed = SecretBox(tmp_path / "one.key").seal(b"secret")
    with pytest.raises(UserError, match="could not be read"):
        SecretBox(tmp_path / "two.key").unseal(sealed)


def test_a_secret_older_than_allowed_cannot_be_read(tmp_path, monkeypatch):
    box = SecretBox(tmp_path / "otp.key")
    sealed = box.seal(b"secret")
    assert box.unseal(sealed, seconds=60) == b"secret"
    later = time.time() + 62
    monkeypatch.setattr(box, "clock", lambda: later)
    with pytest.raises(UserError, match="expired"):
        box.unseal(sealed, seconds=60)
