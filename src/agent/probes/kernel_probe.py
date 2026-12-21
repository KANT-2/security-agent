import re

from agent.access import CommandResult, Target, commands
from agent.access.commands import KERNEL_SETTING
from agent.probes.fact_spec import FactSpec, Value
from agent.probes.fact_type import FactType
from agent.probes.probe import Probe
from agent.results import UnknownError, UnknownReason

# What the kernel probe reads, with the shape of each and whether it is a list. Only `setting` has
# a subject: the name of the setting, as sysctl writes it.
KERNEL_KEYS = {
    "setting": (FactType.NUMBER, False),
    "unprivileged_userns": (FactType.BOOLEAN, False),
    "modules": (FactType.TEXT, True),
    "modules_blocked": (FactType.TEXT, True),
}

# What the values of an entry mean, where a check could not guess it. A check that looks for
# usb-storage would find it nowhere, and call every server safe.
KERNEL_MEANINGS = {
    "modules": "in the running kernel, loaded or built in; names have _ for -: usb_storage",
    "modules_blocked": "can never be loaded; names have _ for -: usb_storage",
}

MODULE = re.compile(r"[A-Za-z0-9_-]{1,64}")
NUMBER = re.compile(r"-?[0-9]{1,18}")


class KernelProbe(Probe):
    """Reads the running kernel's settings and modules, without root (CHK-01, CHK-06)."""

    name = "kernel"
    label = "Kernel settings and modules"

    async def read(self, target: Target, spec: FactSpec) -> Value:
        """Read what `spec.key` says:

        - setting: the number in the kernel setting `spec.subject`, such as net.ipv4.tcp_sack.
        - unprivileged_userns: whether a user without rights can make a user namespace. Any limit
          that forbids it counts, whatever the distribution calls it. Ubuntu's AppArmor limit does
          not: ways around it are public (2026-12-21).
        - modules: the modules in the running kernel, loaded or built in.
        - modules_blocked: those modprobe never loads. A `blacklist` line is not enough: it only
          drops the module's own aliases, and another module can still bring it in.

        Module names are written with _ for -, as the kernel does.
        """
        match spec.key:
            case "setting":
                return await _setting(target, spec)
            case "unprivileged_userns":
                return await _unprivileged_userns(target, spec)
            case "modules":
                result = await target.session.run(commands.kernel_modules())
                return _modules(result, spec, "the kernel's modules could not be read")
            case "modules_blocked":
                result = await target.session.run(commands.blocked_modules())
                return _modules(result, spec, "modprobe gave no configuration")
        raise UnknownError(spec.name, UnknownReason.COLLECTION_FAILED, "not a kernel state")


async def _setting(target: Target, spec: FactSpec) -> int:
    if not KERNEL_SETTING.fullmatch(spec.subject):
        raise UnknownError(spec.name, UnknownReason.COLLECTION_FAILED, "not a kernel setting")
    result = await target.session.run(commands.kernel_setting(spec.subject))
    if result.exit_code != 0:
        if "No such file or directory" in result.stderr:
            detail = "the kernel has no such setting"
            raise UnknownError(spec.name, UnknownReason.NOT_COLLECTED, detail)
        if "Permission denied" in result.stderr:
            raise UnknownError(spec.name, UnknownReason.PERMISSION_DENIED)
        raise UnknownError(spec.name, UnknownReason.COLLECTION_FAILED, "it could not be read")
    return _number(result.stdout.strip(), spec)


async def _unprivileged_userns(target: Target, spec: FactSpec) -> bool:
    """A kernel without user namespaces makes none. Otherwise each limit there is must allow it."""
    result = await target.session.run(commands.user_namespaces())
    fields = dict(line.split("\t", 1) for line in result.stdout.splitlines() if "\t" in line)
    support = fields.pop("support", "")
    if result.exit_code != 0 or support not in ("yes", "no"):
        raise UnknownError(spec.name, UnknownReason.COLLECTION_FAILED, "the limits were not read")
    return support == "yes" and all(_number(limit, spec) != 0 for limit in fields.values())


def _modules(result: CommandResult, spec: FactSpec, failed: str) -> tuple[str, ...]:
    names = result.stdout.split()
    if result.exit_code != 0 or not all(MODULE.fullmatch(name) for name in names):
        raise UnknownError(spec.name, UnknownReason.COLLECTION_FAILED, failed)
    return tuple(sorted({name.replace("-", "_") for name in names}))


def _number(raw: str, spec: FactSpec) -> int:
    if not NUMBER.fullmatch(raw):
        raise UnknownError(spec.name, UnknownReason.COLLECTION_FAILED, "not one number")
    return int(raw)
