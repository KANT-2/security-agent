import argon2
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from agent.users.user_error import UserError

SHORTEST = 12
LONGEST = 128


class PasswordHasher:
    """Hashes passwords with argon2id and checks them against a hash (WEB-01).

    Only the hash is kept. A password is 12 to 128 characters, with no other rule: length makes it
    hard to guess. The cost settings are argon2's defaults; tests may pass cheaper ones.
    """

    def __init__(self, *, time_cost: int | None = None, memory_cost: int | None = None) -> None:
        settings = {"time_cost": time_cost, "memory_cost": memory_cost}
        self._hasher = argon2.PasswordHasher(**{k: v for k, v in settings.items() if v is not None})
        self._decoy: str | None = None

    def hash(self, password: str) -> str:
        """Raises UserError if the password is too short or too long."""
        check_password(password)
        return self._hasher.hash(password)

    def matches(self, password_hash: str | None, password: str) -> bool:
        """Whether the password is the one hashed. None checks a decoy and is always False."""
        if self._decoy is None:
            # Checked when there is no hash to check against, so a wrong login takes as long as
            # a wrong password and does not tell which logins exist. Made on first need.
            self._decoy = self._hasher.hash("vuln-agent decoy password")
        try:
            self._hasher.verify(password_hash or self._decoy, password)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False
        return password_hash is not None


def check_password(password: str) -> None:
    if not SHORTEST <= len(password) <= LONGEST:
        raise UserError(f"A password is {SHORTEST} to {LONGEST} characters", code="password_length")
    if not password.strip():
        raise UserError("A password cannot be only spaces", code="password_blank")
