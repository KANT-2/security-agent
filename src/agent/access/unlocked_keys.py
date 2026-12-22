import time
from collections.abc import Callable
from pathlib import Path

import asyncssh

from agent.servers import ServerError

# An hour after it was unlocked, a key asks for its passphrase again.
UNLOCKED_SECONDS = 60 * 60


class UnlockedKeys:
    """The work keys administrators unlocked, in the memory of this process only (REM-01).

    The files stay locked with a passphrase that is stored nowhere, so whoever copies them cannot
    use them. Each administrator unlocks a server's key for themselves.
    """

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self.clock = clock
        self._keys: dict[tuple[str, int], tuple[asyncssh.SSHKey, float]] = {}

    def unlock(self, server: str, key_path: Path, passphrase: str, *, actor: int) -> None:
        """Raises ServerError if the passphrase is wrong or the file cannot be read."""
        try:
            key = asyncssh.read_private_key(str(key_path), passphrase)
        except asyncssh.KeyEncryptionError:
            raise ServerError(
                "The passphrase does not open the key", code="work_passphrase_wrong"
            ) from None
        except (OSError, asyncssh.KeyImportError, ValueError):
            # What the file holds is never put in a message.
            raise ServerError(
                "The work account's key file cannot be read", code="work_key_unreadable"
            ) from None
        self._keys[server, actor] = key, self.clock() + UNLOCKED_SECONDS

    def get(self, server: str, *, actor: int) -> asyncssh.SSHKey | None:
        """The key, or None if this administrator has to unlock it."""
        self._drop_expired()
        found = self._keys.get((server, actor))
        return None if found is None else found[0]

    def lock(self, server: str, *, actor: int) -> None:
        self._keys.pop((server, actor), None)

    def forget(self, server: str) -> None:
        """Lock a server's key for everyone, as when its work account is removed."""
        for held in [held for held in self._keys if held[0] == server]:
            self._keys.pop(held, None)

    def _drop_expired(self) -> None:
        now = self.clock()
        for held in [held for held, (_, until) in list(self._keys.items()) if until <= now]:
            self._keys.pop(held, None)
