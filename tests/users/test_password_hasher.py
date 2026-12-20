"""WEB-01: passwords are kept as argon2id hashes."""

import pytest

from agent.users import PasswordHasher, UserError


@pytest.fixture
def hasher():
    return PasswordHasher(time_cost=1, memory_cost=1024)


def test_only_the_password_matches_its_hash(hasher):
    stored = hasher.hash("correct horse battery")
    assert stored.startswith("$argon2id$")
    assert "correct horse" not in stored
    assert hasher.matches(stored, "correct horse battery")
    assert not hasher.matches(stored, "correct horse batterY")


def test_without_a_hash_nothing_matches(hasher):
    """A missing user is checked against a decoy, which never lets anyone in."""
    assert not hasher.matches(None, "vuln-agent decoy password")
    assert not hasher.matches("not a hash", "anything at all")


@pytest.mark.parametrize(
    ("password", "said"),
    [("short", "12 to 128"), ("x" * 129, "12 to 128"), (" " * 12, "only spaces")],
)
def test_a_password_is_long_enough(hasher, password, said):
    with pytest.raises(UserError, match=said):
        hasher.hash(password)
