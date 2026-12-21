from collections.abc import Mapping
from dataclasses import dataclass
from typing import Self

from agent.access import SshSession, commands
from agent.results import UnknownError, UnknownReason

SUBJECT = "samba settings"


@dataclass(frozen=True)
class SambaSettings:
    """The settings Samba uses on a server that facts are about, as testparm tells them (CHK-01).

    `general` are those of [global] and `shares` those of each share, without its name. A share
    has only what differs from [global], so what it lacks is there. They stay in the probe: only
    the values of catalog entries leave it (CHK-06).
    """

    general: Mapping[str, str]
    shares: tuple[Mapping[str, str], ...]

    @classmethod
    async def read(cls, session: SshSession) -> Self:
        """Read them. Raises UnknownError if they cannot be told for every client (CHK-04)."""
        result = await session.run(commands.samba_settings())
        if result.exit_code != 0:
            raise _unknown(UnknownReason.COLLECTION_FAILED, "Samba's settings could not be read")
        return cls.parse(result.stdout)

    @classmethod
    def parse(cls, output: str) -> Self:
        """Read the output of commands.samba_settings. Raises UnknownError if they are unknown."""
        lines = [line.split("\t", 1) for line in output.splitlines()]
        if any(len(line) != 2 for line in lines):
            raise _unknown(UnknownReason.COLLECTION_FAILED, "unexpected testparm output")
        sections: list[tuple[str, dict[str, str]]] = []
        said: set[tuple[str, str]] = set()
        for name, value in lines:
            if name == "section":
                sections.append((value, {}))
            elif sections:
                sections[-1][1][name] = value
            else:
                said.add((name, value))
        if ("file", "missing") in said:
            raise _unknown(UnknownReason.NOT_COLLECTED, "there are no Samba settings")
        if ("file", "unreadable") in said:
            raise _unknown(UnknownReason.PERMISSION_DENIED, "")
        if ("testparm", "missing") in said:
            raise _unknown(UnknownReason.NOT_COLLECTED, "testparm is not installed")
        if ("include", "client") in said:
            detail = "Samba includes another file for each client"
            raise _unknown(UnknownReason.INCOMPLETE, detail)
        if ("include", "unread") in said:
            raise _unknown(UnknownReason.INCOMPLETE, "an included file could not be read")
        if ("loaded", "yes") not in said:
            raise _unknown(UnknownReason.COLLECTION_FAILED, "testparm could not load the settings")
        general = [settings for kind, settings in sections if kind == "global"]
        if len(general) != 1:
            raise _unknown(UnknownReason.COLLECTION_FAILED, "unexpected testparm output")
        if general[0].get("config file"):
            # Samba goes on to that file, which testparm does not read.
            raise _unknown(UnknownReason.INCOMPLETE, "Samba takes its settings from another file")
        shares = tuple(settings for kind, settings in sections if kind == "share")
        return cls(general[0], shares)

    def setting(self, name: str) -> str:
        """A setting of [global]. Raises UnknownError if this Samba has none of that name."""
        if name not in self.general:
            raise _unknown(UnknownReason.NOT_COLLECTED, "Samba has no such setting")
        return self.general[name].lower()

    def fruit_default_options(self) -> bool:
        """Whether files are shared through vfs_fruit with one of its two options at its default.

        Those are fruit:metadata at netatalk and fruit:resource at file. A share takes what it
        does not set from [global], which counts as a share itself: the hidden ones have it.
        """
        for share in ({}, *self.shares):
            used = {**self.general, **share}
            modules = used.get("vfs objects", "").replace(",", " ").lower().split()
            if "fruit" not in modules:
                continue
            metadata = used.get("fruit:metadata", "netatalk").lower()
            resource = used.get("fruit:resource", "file").lower()
            if metadata == "netatalk" or resource == "file":
                return True
        return False


def _unknown(reason: UnknownReason, detail: str) -> UnknownError:
    # What testparm said is never repeated: it may quote the settings.
    return UnknownError(SUBJECT, reason, detail)
