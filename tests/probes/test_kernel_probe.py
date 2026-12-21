"""CHK-01: the kernel's settings and modules, read by the real commands from a made-up /proc."""

import asyncio
import shutil
import subprocess
from unittest.mock import create_autospec

import pytest

from agent.access import CommandResult, RootReader, SshSession, Target
from agent.probes import FactSpec, FactType
from agent.probes.kernel_probe import KERNEL_KEYS, KernelProbe
from agent.results import UnknownError, UnknownReason
from agent.servers import Server

SERVER = Server("web1", "web1.internal", "scan", "/keys/scan", "ssh-ed25519 AAAA")
RELEASE = "6.12.0-1-amd64"
MODPROBE = """#!/bin/sh
[ "$*" = --showconfig ] || exit 1
echo "libkmod: ERROR: ignoring bad line: secret" >&2
cat "$(dirname "$0")/modprobe.conf"
"""
# As kmod's modprobe --showconfig prints it.
CONFIG = """mask tipc
blacklist nouveau
blacklist pcspkr
install dccp /bin/true
install sctp /usr/bin/false
install rds /sbin/modprobe --ignore-install rds; /usr/local/bin/notify token
install usb-storage /bin/false
install bluetooth /bin/false; /sbin/modprobe --ignore-install bluetooth
alias net-pf-10 off
options snd_hda_intel power_save=1

# End of configuration files. Dumping indexes now:

alias symbol:x y
"""


class FakeServer:
    """Runs the commands on this computer, with the files of `files` for /proc and /lib/modules."""

    def __init__(self, folder, files, modprobe=None):
        self.root = folder / "server"
        for path, text in files.items():
            file = self.root / path.lstrip("/")
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(text)
        binaries = folder / "bin"
        binaries.mkdir()
        for tool in ("sh", "env", "cat", "awk"):
            (binaries / tool).symlink_to(shutil.which(tool))
        self._program(binaries / "uname", f"#!/bin/sh\necho {RELEASE}\n")
        if modprobe is not None:
            (binaries / "modprobe.conf").write_text(modprobe)
            (binaries / "dirname").symlink_to(shutil.which("dirname"))
            self._program(binaries / "modprobe", MODPROBE)
        self.environment = {"PATH": str(binaries)}
        self.results = []

    def _program(self, path, text):
        path.write_text(text)
        path.chmod(0o755)

    def _here(self, argument):
        for place in ("/proc/", "/lib/modules/"):
            argument = argument.replace(place, f"{self.root}{place}")
        # No program of this computer stands in for one the server does not have.
        return argument.replace(":/usr/sbin:/sbin", "")

    async def run(self, command):
        done = await asyncio.to_thread(
            subprocess.run,
            [self._here(argument) for argument in command.arguments],
            capture_output=True,
            text=True,
            env=self.environment,
            check=False,
        )
        self.results.append(CommandResult(done.returncode, done.stdout, done.stderr))
        return self.results[-1]


def fact(key, subject=""):
    kind, many = KERNEL_KEYS[key]
    return FactSpec(f"kernel.{key}", "kernel", subject, kind, key, many=many, reason="r")


def read(session, spec):
    target = Target(SERVER, session, create_autospec(RootReader, instance=True))
    return asyncio.run(KernelProbe().read(target, spec))


def unknown(session, spec):
    with pytest.raises(UnknownError) as raised:
        read(session, spec)
    return raised.value.unknown


def test_a_setting_is_the_number_the_kernel_uses(tmp_path):
    server = FakeServer(tmp_path, {"/proc/sys/net/ipv4/tcp_sack": "1\n"})
    assert read(server, fact("setting", "net.ipv4.tcp_sack")) == 1


def test_a_setting_the_kernel_does_not_have_is_unknown(tmp_path):
    """CHK-04: a missing setting says nothing about how the kernel behaves."""
    missing = unknown(FakeServer(tmp_path, {}), fact("setting", "kernel.unprivileged_bpf_disabled"))
    assert missing.reason is UnknownReason.NOT_COLLECTED
    assert missing.detail == "the kernel has no such setting"


@pytest.mark.parametrize("text", ["", "4096\t131072\t6291456\n", "cubic\n", "1\n2\n", "9" * 19])
def test_a_setting_that_is_not_one_number_is_unknown(tmp_path, text):
    server = FakeServer(tmp_path, {"/proc/sys/net/ipv4/tcp_rmem": text})
    found = unknown(server, fact("setting", "net.ipv4.tcp_rmem"))
    assert found.reason is UnknownReason.COLLECTION_FAILED
    assert found.detail == "not one number"


def test_a_setting_the_account_may_not_read_is_denied():
    session = create_autospec(SshSession, instance=True)
    session.run.return_value = CommandResult(1, "", "cat: /proc/sys/x/y: Permission denied\n")
    assert unknown(session, fact("setting", "x.y")).reason is UnknownReason.PERMISSION_DENIED


SUPPORT = {"/proc/self/ns/user": ""}
LIMIT = "/proc/sys/user/max_user_namespaces"
CLONE = "/proc/sys/kernel/unprivileged_userns_clone"


@pytest.mark.parametrize(
    ("files", "possible"),
    [
        (SUPPORT | {LIMIT: "61221\n"}, True),
        (SUPPORT | {LIMIT: "61221\n", CLONE: "1\n"}, True),
        # RHEL's way to forbid them, then Debian's.
        (SUPPORT | {LIMIT: "0\n"}, False),
        (SUPPORT | {LIMIT: "61221\n", CLONE: "0\n"}, False),
        # A kernel before 4.9 has no limit, and one built without them makes none.
        (SUPPORT, True),
        ({LIMIT: "61221\n"}, False),
        # Ubuntu's AppArmor limit does not count (2026-12-21).
        (
            SUPPORT
            | {LIMIT: "1\n", "/proc/sys/kernel/apparmor_restrict_unprivileged_userns": "1\n"},
            True,
        ),
    ],
)
def test_any_limit_that_forbids_user_namespaces_counts(tmp_path, files, possible):
    assert read(FakeServer(tmp_path, files), fact("unprivileged_userns")) is possible


def test_a_limit_on_user_namespaces_that_cannot_be_read_is_unknown(tmp_path):
    """CHK-04: neither possible nor impossible."""
    server = FakeServer(tmp_path, SUPPORT | {f"{LIMIT}/not-a-file": ""})
    assert unknown(server, fact("unprivileged_userns")).detail == "the limits were not read"
    (tmp_path / "2").mkdir()
    broken = FakeServer(tmp_path / "2", SUPPORT | {LIMIT: "many\n"})
    assert unknown(broken, fact("unprivileged_userns")).detail == "not one number"


LOADED = "ext4 1101824 2 - Live 0x0\nnf_tables 380928 0 - Live 0x0\n"
BUILT_IN = "kernel/net/tipc/tipc.ko\nkernel/drivers/usb/storage/usb-storage.ko\n"


def test_modules_built_in_count_as_in_the_kernel(tmp_path):
    """One built in is not in /proc/modules, so its absence there would pass for safe."""
    files = {
        "/proc/modules": LOADED,
        f"/lib/modules/{RELEASE}/modules.builtin": BUILT_IN,
    }
    found = read(FakeServer(tmp_path, files), fact("modules"))
    assert found == ("ext4", "nf_tables", "tipc", "usb_storage")


@pytest.mark.parametrize(
    "files",
    [
        {"/proc/modules": LOADED},
        {f"/lib/modules/{RELEASE}/modules.builtin": BUILT_IN},
        {"/proc/modules": "a;b 1\n", f"/lib/modules/{RELEASE}/modules.builtin": BUILT_IN},
    ],
)
def test_a_part_of_the_modules_is_not_taken_for_all(tmp_path, files):
    found = unknown(FakeServer(tmp_path, files), fact("modules"))
    assert found.reason is UnknownReason.COLLECTION_FAILED
    assert found.detail == "the kernel's modules could not be read"


def test_only_modules_that_can_never_load_are_blocked(tmp_path):
    """A blacklist line only drops the module's aliases (modprobe.d(5)), and an install line may
    still load it. The other lines, which may hold any command, never leave the server."""
    server = FakeServer(tmp_path, {}, modprobe=CONFIG)
    assert read(server, fact("modules_blocked")) == ("dccp", "sctp", "tipc", "usb_storage")
    [result] = server.results
    assert "token" not in result.stdout
    assert "secret" not in result.stderr


def test_no_module_blocked_differs_from_no_answer(tmp_path):
    assert read(FakeServer(tmp_path, {}, modprobe=""), fact("modules_blocked")) == ()
    (tmp_path / "2").mkdir()
    found = unknown(FakeServer(tmp_path / "2", {}), fact("modules_blocked"))
    assert found.detail == "modprobe gave no configuration"


def test_other_states_are_refused():
    session = create_autospec(SshSession, instance=True)
    spec = FactSpec("kernel.x", "kernel", "", FactType.NUMBER, "x")
    assert unknown(session, spec).detail == "not a kernel state"
    assert unknown(session, fact("setting", "../etc/passwd")).detail == "not a kernel setting"
    session.run.assert_not_called()
