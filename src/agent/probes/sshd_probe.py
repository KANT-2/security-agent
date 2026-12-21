import re

from agent.access import SshdSettings, Target
from agent.probes.fact_spec import FactSpec, Value
from agent.probes.fact_type import FactType
from agent.probes.probe import Probe
from agent.results import UnknownError, UnknownReason

# A setting as sshd -T names it, such as permitrootlogin.
SSHD_KEY = re.compile(r"[a-z][a-z0-9]{0,63}")

# The shapes a setting can be read as. VERSION means nothing for a setting.
SSHD_SHAPES = (FactType.BOOLEAN, FactType.NUMBER, FactType.CHOICE, FactType.TEXT)

BOOLEANS = {"yes": True, "no": False}

# Two names of one value, and the one a fact holds. Up to 10.0, sshd -T prints without-password
# where the settings say prohibit-password (servconf.c), which is the default. A check that allows
# prohibit-password alone would call nearly every such server vulnerable.
SSHD_ALIASES = {"permitrootlogin": {"without-password": "prohibit-password"}}

# Settings sshd -T prints on one line as a list, with commas between the names.
COMMA_LISTS = frozenset(
    {
        "casignaturealgorithms",
        "ciphers",
        "hostbasedacceptedalgorithms",
        "hostkeyalgorithms",
        "kexalgorithms",
        "macs",
        "pubkeyacceptedalgorithms",
    }
)


class SshdProbe(Probe):
    """Reads the settings sshd uses, with `sshd -T` as root through a sudo rule (CHK-01, SRV-05)."""

    name = "sshd"
    label = "sshd setting"
    root_only = True

    async def read(self, target: Target, spec: FactSpec) -> Value:
        """Read the setting `spec.key`, as sshd -T names it: permitrootlogin, maxauthtries.

        sshd -T must run as root, so only an entry an administrator marked root is read, and only
        with the user's leave on that server (SRV-05). yes and no are booleans, numbers are whole
        numbers, and a choice must be one of the entry's. A setting with several values is read
        only by an entry that takes many, which gets the names of a list such as ciphers apart. Nothing but the value of `spec.key` leaves this method,
        and no message holds a value (CHK-06).
        """
        if not spec.root:
            raise UnknownError(
                spec.name, UnknownReason.ROOT_REQUIRED, "its catalog entry is not read as root"
            )
        try:
            settings = await SshdSettings.read(target.root, target.server.name)
        except UnknownError as error:
            raise UnknownError(spec.name, error.unknown.reason, error.unknown.detail) from None
        found = settings.values.get(spec.key)
        if not found:
            raise UnknownError(spec.name, UnknownReason.NOT_COLLECTED, "sshd has no such setting")
        if spec.many and spec.key in COMMA_LISTS:
            found = tuple(name for line in found for name in line.split(",") if name)
            if not found:
                # sshd always has some, so an empty list would say that a weak one is not there.
                raise UnknownError(
                    spec.name, UnknownReason.COLLECTION_FAILED, "sshd gives an empty list"
                )
        values = tuple(_value(spec, raw) for raw in found)
        if spec.many:
            return values
        if len(values) > 1:
            raise UnknownError(
                spec.name, UnknownReason.COLLECTION_FAILED, "sshd gives it several values"
            )
        return values[0]


def _value(spec: FactSpec, raw: str) -> bool | int | str:
    """A value as the entry reads it. Messages name the shape, never the value."""
    known = SSHD_ALIASES.get(spec.key, {}).get(raw, raw)
    if known in spec.choices or spec.type is FactType.TEXT:
        raw = known
    match spec.type:
        case FactType.BOOLEAN if raw in BOOLEANS:
            return BOOLEANS[raw]
        case FactType.NUMBER if raw.isascii() and raw.isdigit():
            return int(raw)
        case FactType.CHOICE if raw in spec.choices:
            return raw
        case FactType.TEXT:
            return raw
    raise UnknownError(spec.name, UnknownReason.COLLECTION_FAILED, f"not a {spec.type} value")
