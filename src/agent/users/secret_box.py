import os
import time
from collections.abc import Callable
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from agent.users.user_error import UserError


class SecretBox:
    """Encrypts the TOTP secrets kept in the database with a key kept in the data directory.

    Whoever reads the database alone cannot make codes. The key is made on first use, readable by
    the agent's account only. If it is lost, no authenticator app works any more: every user then
    sets up again with a setup code (WEB-01).
    """

    def __init__(self, path: Path, clock: Callable[[], float] = time.time) -> None:
        self.path = path
        self.clock = clock
        self._fernet: Fernet | None = None

    def seal(self, secret: bytes) -> bytes:
        return self._key().encrypt(secret)

    def unseal(self, sealed: bytes, *, seconds: int | None = None) -> bytes:
        """Raises UserError if it was not sealed with this key, or more than `seconds` ago."""
        try:
            if seconds is None:
                return self._key().decrypt(sealed)
            return self._key().decrypt_at_time(sealed, seconds, int(self.clock()))
        except InvalidToken:
            raise UserError(
                "The secret could not be read: it expired or was not made here",
                code="secret_unreadable",
            ) from None

    def _key(self) -> Fernet:
        if self._fernet is None:
            self._fernet = Fernet(_read_or_make(self.path))
        return self._fernet


def _read_or_make(path: Path) -> bytes:
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return path.read_bytes().strip()
    key = Fernet.generate_key()
    with os.fdopen(descriptor, "wb") as file:
        file.write(key)
    return key
