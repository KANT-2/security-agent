import re
import shlex
from dataclasses import dataclass
from typing import Self

from agent.access.commands import os_release
from agent.access.ssh_session import SshSession
from agent.results import UnknownError, UnknownReason, one_line

SUBJECT = "the operating system"

# ID and VERSION_ID as os-release(5) allows them. ID becomes lower case before it is compared.
_ID = re.compile(r"[a-z0-9._-]{1,64}")
_RELEASE = re.compile(r"[A-Za-z0-9._-]{0,64}")
# The most characters kept of the name to show and of the kernel's release.
_SHOWN = 200


@dataclass(frozen=True)
class OperatingSystem:
    """`distro_id` and `release` are ID and VERSION_ID from /etc/os-release.

    `release` is empty on rolling releases, which have no VERSION_ID. `label` is PRETTY_NAME, text
    from the server: show it as plain text (SEC-06). It and `running_kernel` are one printable line.
    """

    distro_id: str
    release: str
    label: str
    running_kernel: str

    @classmethod
    async def detect(cls, session: SshSession) -> Self:
        """Raises UnknownError if the system cannot be identified."""
        result = await session.run(os_release())
        if result.exit_code != 0:
            raise UnknownError(
                SUBJECT, UnknownReason.COLLECTION_FAILED, "os-release could not be read"
            )
        kernel, _, text = result.stdout.partition("\n")
        fields = _fields(text)
        distro_id = fields.get("ID", "").lower()
        if not distro_id or not kernel.strip():
            raise UnknownError(
                SUBJECT, UnknownReason.COLLECTION_FAILED, "os-release names no distribution"
            )
        release = fields.get("VERSION_ID", "")
        if not _ID.fullmatch(distro_id) or not _RELEASE.fullmatch(release):
            # Not repeated: it is text from the server.
            raise UnknownError(
                SUBJECT, UnknownReason.COLLECTION_FAILED, "os-release holds a malformed ID"
            )
        name = fields.get("NAME", distro_id)
        label = fields.get("PRETTY_NAME") or f"{name} {release}".strip()
        return cls(distro_id, release, one_line(label, _SHOWN), one_line(kernel.strip(), _SHOWN))


def _fields(text: str) -> dict[str, str]:
    """The variables of an os-release file. Values are quoted as in a shell."""
    fields = {}
    for line in text.splitlines():
        name, equals, value = line.strip().partition("=")
        if not equals or not name or name.startswith("#"):
            continue
        try:
            fields[name] = " ".join(shlex.split(value))
        except ValueError:
            fields[name] = value
    return fields
