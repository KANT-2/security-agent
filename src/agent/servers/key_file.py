import os
import stat
from pathlib import Path

from agent.servers.server_error import ServerError


def check_key_file(path: Path) -> None:
    """Raise ServerError unless the private key exists and only its owner can read it (SRV-01).

    Any permission for the group or others is refused, as OpenSSH refuses such keys. The agent
    must be able to read the key, so a file only another account can read is refused as well.
    Only the path is ever named: the key itself is never read here.
    """
    try:
        status = path.stat()
    except OSError:
        raise ServerError(f"There is no key file at {path}") from None
    if not stat.S_ISREG(status.st_mode):
        raise ServerError(f"{path} is not a file")
    if status.st_mode & 0o077:
        raise ServerError(
            f"Other users can access the key file {path}. Make it readable by its owner only:"
            f" chmod 600 {path}"
        )
    if not os.access(path, os.R_OK):
        raise ServerError(f"The agent cannot read the key file {path}")
