"""Go and Rust programs, found by the OpenSSH test server and read by the collector (VUL-03).

The programs are ELF files made here, with the sections real ones have. The search was compared with
`go version -m` on programs of Go 1.26 for five processors too, which is not repeated here: tests
need neither Go nor the internet.
"""

import asyncio
import json
import os
import struct
import zlib
from unittest.mock import create_autospec

import pytest

from agent.access import CommandResult, OperatingSystem, RootReader, SshSession, Target, commands
from agent.packages import COLLECTORS, Package
from agent.results import Unknown, UnknownReason
from agent.servers import Server

DEBIAN = OperatingSystem("debian", "12", "Debian 12", "6.1.0-21-amd64")
LABEL = "Go and Rust packages"
OLD_GO = "Go programs from before Go 1.18, without a readable module list"
NO_LIST = "Rust programs without a dependency list"
PACKED = "packed programs, whose contents cannot be read"
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
RUSTC = b"GCC: (GNU) 14.2.0\0rustc version 1.83.0 (90b35a623 2024-11-26)\0"

MODULES = """\
path\texample.com/gateway
mod\texample.com/gateway\t(devel)\t
dep\texample.com/local\tv0.0.0
=>\t./local\t(devel)\t
dep\tgithub.com/docker/docker\tv20.10.7+incompatible\th1:hash=
dep\tgithub.com/gorilla/websocket\tv1.4.0
=>\tgithub.com/acme/websocket\tv1.4.1\th1:hash=
dep\tgolang.org/x/text\tv0.3.5\th1:hash=
build\t-ldflags="-X main.token=hunter2"
build\tvcs.revision=hunter2
"""


def elf(sections, wide=True, order="<", table=True):
    """An ELF file over 64 KiB with these sections, for a processor of 64 or 32 bits."""
    names = b"\0" + b"".join(name.encode() + b"\0" for name in (*sections, ".shstrtab"))
    contents = [*sections.values(), names]
    body = bytes(70_000)
    offset = (64 if wide else 52) + len(body)
    entry = "IIQQQQIIQQ" if wide else "IIIIIIIIII"
    headers = [struct.pack(order + entry, *[0] * 10)]
    for name, content in zip((*sections, ".shstrtab"), contents, strict=True):
        at = names.index(b"\0" + name.encode() + b"\0") + 1
        headers.append(struct.pack(order + entry, at, 1, 0, 0, offset, len(content), 0, 0, 1, 0))
        body += content
        offset += len(content)
    start = offset if table else 0
    count = len(headers) if table else 0
    magic = b"\x7fELF" + bytes([2 if wide else 1, 1 if order == "<" else 2, 1]) + bytes(9)
    sizes = (64, 0, 0, 64, count, count - 1) if wide else (52, 0, 0, 40, count, count - 1)
    fields = "HHIQQQIHHHHHH" if wide else "HHIIIIIHHHHHH"
    header = struct.pack(order + fields, 2, 62, 1, 0, 0, start, 0, *(max(n, 0) for n in sizes))
    return magic + header + body + (b"".join(headers) if table else b"")


def length(number):
    """A number as Go writes lengths: seven bits a byte, the lowest first."""
    written = bytearray()
    while number >= 128:
        written.append(number & 127 | 128)
        number >>= 7
    return bytes([*written, number])


def go(version="go1.22.3", modules=MODULES, flags=2):
    """.go.buildinfo as Go 1.18 and newer write it, its modules between two marks of 16 bytes."""
    start = bytes.fromhex("3077af0c9274080241e1c107e6d618e6")
    end = bytes.fromhex("f932433186182072008242104116d8f2")
    listed = start + modules.encode() + end if modules else b""
    header = b"\xff Go buildinf:" + bytes([8, flags]) + bytes(16)
    return header + length(len(version)) + version.encode() + length(len(listed)) + listed


def crates(*packages):
    """.dep-v0 as cargo auditable writes it."""
    return zlib.compress(json.dumps({"packages": list(packages)}).encode())


def crate(name, version, source="crates.io", **more):
    return {"name": name, "version": version, "source": source, **more}


def program(path, *args, **changes):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(elf(*args, **changes))
    path.chmod(0o755)
    return str(path)


def collect(openssh, root):
    server = openssh.server(library_roots=(str(root),))

    async def run():
        async with SshSession(server) as session:
            target = Target(server, session, create_autospec(RootReader, instance=True))
            return await COLLECTORS["programs"].collect(target, DEBIAN)

    return asyncio.run(run())


def found(inventory):
    return {(p.ecosystem, p.name, p.version, p.location) for p in inventory.packages}


@pytest.mark.parametrize("wide", [True, False], ids=["64-bit", "32-bit"])
@pytest.mark.parametrize("order", ["<", ">"], ids=["little-endian", "big-endian"])
def test_the_modules_of_a_go_program_are_found(openssh, tmp_path, wide, order):
    """With the module that replaced another, and Go's standard library by Go's own version."""
    root = tmp_path / "srv"
    path = program(root / "gateway", {".text": b"x", ".go.buildinfo": go()}, wide, order)
    inventory = collect(openssh, root)
    assert found(inventory) == {
        ("Go", "stdlib", "1.22.3", path),
        ("Go", "github.com/docker/docker", "20.10.7+incompatible", path),
        ("Go", "github.com/acme/websocket", "1.4.1", path),
        ("Go", "golang.org/x/text", "0.3.5", path),
    }
    assert inventory.unknowns == ()


def test_build_settings_never_leave_the_server(openssh, tmp_path):
    """They hold what -ldflags sets, which can be a secret (SEC-04)."""
    root = tmp_path / "srv"
    program(root / "gateway", {".go.buildinfo": go()})

    async def run():
        async with SshSession(openssh.server()) as session:
            return await session.run(commands.find_programs([str(root)]))

    printed = asyncio.run(run()).stdout
    assert "golang.org/x/text" in printed
    assert "hunter2" not in printed and "h1:" not in printed


@pytest.mark.parametrize(
    "written, version",
    [
        ("go1.22", "1.22.0"),
        ("go1.23rc2", "1.23.0-rc.2"),
        ("go1.22.7 (Red Hat 1.22.7-1.el9)", "1.22.7"),
        ("go1.26.1-X:nodwarf5", "1.26.1"),
        ("go1.21.3 X:boringcrypto", "1.21.3"),
        ("go1.24.1+auto", "1.24.1"),
    ],
)
def test_go_versions_are_written_as_osv_writes_them(openssh, tmp_path, written, version):
    path = program(tmp_path / "srv/tool", {".go.buildinfo": go(written, "")})
    assert found(collect(openssh, tmp_path / "srv")) == {("Go", "stdlib", version, path)}


def test_the_go_toolchain_is_reported_once(openssh, tmp_path):
    """Its compiler and linker come and go with its go command."""
    root = tmp_path / "srv"
    listed = {".go.buildinfo": go("go1.22.3", "path\tcmd/go\n")}
    path = program(root / "go/bin/go", listed)
    listed = {".go.buildinfo": go("go1.22.3", "path\tcmd/compile\n")}
    program(root / "go/pkg/tool/linux_amd64/compile", listed)
    assert found(collect(openssh, root)) == {("Go", "stdlib", "1.22.3", path)}


def test_the_crates_of_a_rust_program_are_found(openssh, tmp_path):
    """Those of crates.io that are in the program, not those that only built it."""
    root = tmp_path / "srv"
    listed = crates(
        crate("app", "0.1.0", "local", root=True),
        crate("smallvec", "1.6.0"),
        crate("time", "0.1.43", kind="runtime"),
        crate("cc", "1.0.79", kind="build"),
        crate("internal", "1.0.0", "git"),
    )
    path = program(root / "app", {".dep-v0": listed, ".comment": RUSTC})
    inventory = collect(openssh, root)
    assert found(inventory) == {
        ("crates.io", "smallvec", "1.6.0", path),
        ("crates.io", "time", "0.1.43", path),
    }
    assert inventory.unknowns == ()


def test_programs_of_cargo_install_are_found(openssh, tmp_path):
    folder = tmp_path / "srv/.cargo"
    folder.mkdir(parents=True)
    installs = {
        f"ripgrep 13.0.0 ({CRATES_IO})": {"bins": ["rg"], "target": "hunter2"},
        "newer 1.0.0 (sparse+https://index.crates.io/)": {},
        "own 0.1.0 (path+file:///home/deploy/own)": {},
        "private 1.0.0 (registry+https://crates.example.com/index)": {},
    }
    (folder / ".crates2.json").write_text(json.dumps({"installs": installs}))
    inventory = collect(openssh, tmp_path / "srv")
    assert inventory.packages == (
        Package("crates.io", "newer", "1.0.0", str(folder)),
        Package("crates.io", "ripgrep", "13.0.0", str(folder)),
    )
    assert "hunter2" not in repr(inventory)


def test_programs_that_do_not_tell_are_not_checked(openssh, tmp_path):
    """They are named, and never taken for safe (CHK-07)."""
    root = tmp_path / "srv"
    old = program(root / "old", {".go.buildinfo": go(flags=0)})
    rust = program(root / "rust", {".comment": RUSTC})
    packed = program(root / "packed", {}, table=False)
    program(root / "c-program", {".comment": b"GCC: (GNU) 14.2.0\0"})
    inventory = collect(openssh, root)
    assert inventory.packages == ()
    uncovered = UnknownReason.NOT_COVERED
    assert set(inventory.unknowns) == {
        Unknown(OLD_GO, uncovered, old),
        Unknown(NO_LIST, uncovered, rust),
        Unknown(PACKED, uncovered, packed),
    }


def test_lists_that_cannot_be_read_are_unknown(openssh, tmp_path):
    root = tmp_path / "srv"
    program(root / "cut", {".dep-v0": crates(crate("smallvec", "1.6.0"))[:-9]})
    program(root / "bomb", {".dep-v0": zlib.compress(bytes(50_000_000))})
    program(root / "own-go", {".go.buildinfo": go("devel go1.23-abcdef")})
    inventory = collect(openssh, root)
    assert inventory.packages == ()
    detail = "3 lists of what programs were built from could not be read"
    assert inventory.unknowns == (Unknown(LABEL, UnknownReason.INCOMPLETE, detail),)


def test_a_program_the_account_may_not_read_is_unknown(openssh, tmp_path):
    assert os.geteuid() != 0
    root = tmp_path / "srv"
    path = program(root / "gateway", {".go.buildinfo": go()})
    (root / "gateway").chmod(0o311)
    detail = f"the scan account may not read {path}"
    expected = Unknown(LABEL, UnknownReason.PERMISSION_DENIED, detail)
    assert collect(openssh, root).unknowns == (expected,)


def test_programs_of_the_distribution_are_left_out(openssh, tmp_path):
    """Its own advisories cover them (VUL-04). A name is no pattern to dpkg-query."""
    root = tmp_path / "srv"
    program(root / "owned", {".go.buildinfo": go()})
    program(root / "owned-rust", {".comment": RUSTC})
    mine = program(root / "own*", {".go.buildinfo": go(modules="")})
    (openssh.bin / "dpkg-query").write_text(
        f"""#!/bin/sh
case "$2" in
  {root}/owned|{root}/owned-rust|'{root}/own*') exit 0 ;;
esac
exit 1
"""
    )
    (openssh.bin / "dpkg-query").chmod(0o755)
    inventory = collect(openssh, root)
    assert found(inventory) == {("Go", "stdlib", "1.22.3", mine)}
    assert inventory.unknowns == ()


@pytest.mark.parametrize("asked", ["opt", "opt/", "opt/vendor"])
def test_a_package_knows_its_programs_by_the_path_through_a_link(openssh, tmp_path, asked):
    """/opt may be a link to another disk (#238). dpkg-query knows only the path in the package."""
    program(tmp_path / "disk/opt/vendor/owned", {".go.buildinfo": go()})
    mine = program(tmp_path / "disk/opt/vendor/mine", {".go.buildinfo": go(modules="")})
    (tmp_path / "opt").symlink_to("disk/opt")
    (openssh.bin / "dpkg-query").write_text(f'#!/bin/sh\n[ "$2" = {tmp_path}/opt/vendor/owned ]\n')
    (openssh.bin / "dpkg-query").chmod(0o755)
    inventory = collect(openssh, f"{tmp_path}/{asked}")
    assert found(inventory) == {("Go", "stdlib", "1.22.3", mine)}
    assert inventory.unknowns == ()


def test_only_programs_are_read(openssh, tmp_path):
    """Not a file nobody may run, a small one, a script, or a file cut in its header."""
    root = tmp_path / "srv"
    program(root / "data", {".go.buildinfo": go()})
    (root / "data").chmod(0o644)
    for name, contents in {
        "small": elf({".go.buildinfo": go()})[:60_000],
        "script": b"#!/bin/sh\n" + b"# go1.22.3\n" * 9_000,
        "cut": elf({".go.buildinfo": go()})[:70_100],
    }.items():
        (root / name).write_bytes(contents)
        (root / name).chmod(0o755)
    inventory = collect(openssh, root)
    assert (inventory.packages, inventory.unknowns) == ((), ())


def test_a_program_with_a_misleading_name_is_unknown(openssh, tmp_path):
    root = tmp_path / "srv"
    program(root / "x\n#searched\t", {".go.buildinfo": go()})
    [unknown] = collect(openssh, root).unknowns
    assert unknown.detail.startswith("1 directories or files have names that cannot be read safely")


def test_places_not_searched_in_time_are_reported():
    session = create_autospec(SshSession, instance=True)
    session.run.return_value = CommandResult(124, "#searched\t/srv\n", "")
    roots = ("/srv", "/home")
    server = Server("web1", "web1.internal", "scan", "/keys/scan", "ssh-ed25519 AAAA", 22, roots)
    target = Target(server, session, create_autospec(RootReader, instance=True))
    inventory = asyncio.run(COLLECTORS["programs"].collect(target, DEBIAN))
    detail = "not searched within 5 minutes"
    assert inventory.unknowns == (Unknown(f"{LABEL} in /home", UnknownReason.INCOMPLETE, detail),)
