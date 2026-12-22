from collections.abc import Mapping
from dataclasses import dataclass
from typing import Self

from agent.access import SshSession, commands
from agent.results import UnknownError, UnknownReason

SUBJECT = "BIND settings"

# What BIND does where the settings say nothing, 9.11 to 9.20. Later versions say `auto` for
# validation, which is on too.
DEFAULTS = {"recursion": "yes", "dnssec-validation": "yes"}

ON = ("yes", "auto")


@dataclass(frozen=True)
class BindSettings:
    """What BIND's settings say of recursion and validation, as named-checkconf prints them (CHK-01).

    `general` is what `options` sets and `views` what each view does, without its name.
    """

    general: Mapping[str, str]
    views: tuple[Mapping[str, str], ...]

    @classmethod
    async def read(cls, session: SshSession) -> Self:
        """Read them. Raises UnknownError if they could not all be read (CHK-04)."""
        result = await session.run(commands.bind_settings())
        if result.exit_code != 0:
            raise _unknown(UnknownReason.COLLECTION_FAILED, "BIND's settings could not be read")
        return cls.parse(result.stdout)

    @classmethod
    def parse(cls, output: str) -> Self:
        """Read the output of commands.bind_settings. Raises UnknownError if they are unknown."""
        lines = [tuple(line.split("\t", 1)) for line in output.splitlines()]
        if any(len(line) != 2 for line in lines):
            raise _unknown(UnknownReason.COLLECTION_FAILED, "unexpected named-checkconf output")
        sections: list[tuple[str, dict[str, str]]] = []
        said: set[tuple[str, str]] = set()
        for name, value in lines:
            if name == "section":
                sections.append((value, {}))
            elif name in DEFAULTS and sections:
                sections[-1][1][name] = value
            else:
                said.add((name, value))
        if ("file", "missing") in said:
            raise _unknown(UnknownReason.NOT_COLLECTED, "there are no BIND settings")
        if ("file", "several") in said:
            raise _unknown(UnknownReason.INCOMPLETE, "BIND's settings are in more than one place")
        if ("file", "unreadable") in said:
            raise _unknown(UnknownReason.PERMISSION_DENIED, "")
        if ("checkconf", "missing") in said:
            raise _unknown(UnknownReason.NOT_COLLECTED, "named-checkconf is not installed")
        if ("exit", "0") not in said:
            if ("denied", "yes") in said:
                raise _unknown(UnknownReason.PERMISSION_DENIED, "")
            detail = "named-checkconf does not take the settings"
            raise _unknown(UnknownReason.COLLECTION_FAILED, detail)
        general = [settings for kind, settings in sections if kind == "options"]
        if len(general) > 1:
            raise _unknown(UnknownReason.COLLECTION_FAILED, "unexpected named-checkconf output")
        views = tuple(settings for kind, settings in sections if kind == "view")
        return cls(general[0] if general else {}, views)

    def dnssec_validation(self) -> bool:
        """Whether a view both looks names up for clients and leaves validation on.

        A view takes what it does not set from `options`, and without views `options` is the only
        one. With recursion off, no query of a client makes BIND look a name up. What it looks up
        for itself, such as where to send a NOTIFY, it does not validate (DNS_FETCHOPT_NOVALIDATE
        in lib/dns/adb.c, 9.11 to 9.20), but for the names of the root. Raises UnknownError for a
        value BIND does not have.
        """
        for view in self.views or ({},):
            used = {**DEFAULTS, **self.general, **view}
            if any(value not in ("no", *ON) for value in used.values()):
                raise _unknown(UnknownReason.COLLECTION_FAILED, "not a value it can have")
            if all(value in ON for value in used.values()):
                return True
        return False


def _unknown(reason: UnknownReason, detail: str) -> UnknownError:
    # What named-checkconf said is never repeated: it may quote the settings.
    return UnknownError(SUBJECT, reason, detail)
