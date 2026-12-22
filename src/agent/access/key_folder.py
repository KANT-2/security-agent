import os
import secrets
from pathlib import Path

import asyncssh

# Names the key in the scan account's authorized_keys, so whoever reads the file knows whose it is.
COMMENT = "vuln-agent"
WORK_COMMENT = "vuln-agent-work"


class KeyFolder:
    """The private keys the agent makes for servers registered on the web page (SRV-01, #115).

    Each server gets an ed25519 key of its own, in a folder only the agent's account can open. The
    private key never leaves the folder: the page shows only the public line to authorize. Keys
    given by path on the command line are not the folder's, and nothing here touches them.
    """

    def __init__(self, path: Path) -> None:
        self.path = path

    def create(self, server: str) -> Path:
        """Make a key for `server` and return the path of its private key.

        Each key gets a new file, so a key left over from an earlier registration of the same name
        is never reused or replaced.
        """
        return self._make(server, server, COMMENT, None)

    def create_locked(self, server: str, passphrase: str) -> Path:
        """Make a key for the work account of `server`, its file locked with `passphrase` (REM-01).

        Neither the passphrase nor the unlocked key is written anywhere.
        """
        return self._make(server, f"{server}-work", WORK_COMMENT, passphrase)

    def _make(self, server: str, file: str, comment: str, passphrase: str | None) -> Path:
        if not server or Path(server).name != server or server.startswith("."):
            raise ValueError("A server name cannot name a key file")
        self.path.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path.chmod(0o700)
        key = asyncssh.generate_private_key("ssh-ed25519", comment=comment)
        path = self.path / f"{file}-{secrets.token_hex(4)}"
        _write_new(path, key.export_private_key("openssh", passphrase))
        try:
            _write_new(_public(path), key.export_public_key("openssh"))
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        return path

    def owns(self, key_path: Path) -> bool:
        """Whether the agent made this key, rather than being given its path."""
        return key_path.resolve().parent == self.path.resolve()

    def authorized_key(self, key_path: Path) -> str | None:
        """The line to put in the account's authorized_keys, for a key the agent made.

        None for a key given by path, or if its public half cannot be read. `restrict` turns off
        forwarding and terminals, as the server setup asks (SRV-01). Only a work account's key
        gets a terminal back, for the shell an administrator opens (REM-02).
        """
        if not self.owns(key_path):
            return None
        try:
            public = _public(key_path).read_text().strip()
        except OSError:
            return None
        options = "restrict,pty" if public.endswith(f" {WORK_COMMENT}") else "restrict"
        return f"{options} {public}"

    def remove(self, key_path: Path) -> None:
        """Delete a key the agent made. A key given by path stays where it is."""
        if self.owns(key_path):
            key_path.unlink(missing_ok=True)
            _public(key_path).unlink(missing_ok=True)


def _public(key_path: Path) -> Path:
    # Not with_suffix: a server name may have dots.
    return key_path.with_name(key_path.name + ".pub")


def _write_new(path: Path, data: bytes) -> None:
    """Write a file that must not exist yet, readable by its owner only."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as file:
        file.write(data)
