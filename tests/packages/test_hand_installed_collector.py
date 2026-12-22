"""Programs installed by hand, found on the OpenSSH test server in a tree of made-up programs
(CHK-07, #199)."""

import asyncio
from unittest.mock import create_autospec

import pytest

from agent.access import CommandResult, OperatingSystem, RootReader, SshSession, Target
from agent.packages import COLLECTORS, PROGRAM, OutsidePackage
from agent.results import Unknown, UnknownError, UnknownReason
from agent.servers import Server

DEBIAN = OperatingSystem("debian", "12", "Debian 12", "6.1.0-21-amd64")
LABEL = "Programs installed by hand"
UNVERSIONED = "programs without a version that can be compared"


def program(path, *texts, start=b"\x7fELF\x02\x01"):
    """A file with the texts a compiled program keeps among its other bytes."""
    path.parent.mkdir(parents=True, exist_ok=True)
    held = b"\x00\x01".join(text.encode() for text in texts)
    path.write_bytes(start + b"\x00\xff\n" * 30_000 + held + b"\x00" * 100)
    path.chmod(0o755)
    return path


def collect(openssh, *roots):
    server = openssh.server(library_roots=tuple(str(root) for root in roots))

    async def run():
        async with SshSession(server) as session:
            target = Target(server, session, create_autospec(RootReader, instance=True))
            return await COLLECTORS["hand_installed"].collect(target, DEBIAN)

    return asyncio.run(run())


def test_programs_are_found_with_the_version_their_file_states(openssh, tmp_path):
    root = tmp_path / "opt"
    told = {
        "nginx/sbin/nginx": ("nginx", "1.24.0", ["nginx version: nginx/1.24.0", "nginx/9.9.9"]),
        "httpd/bin/httpd": ("httpd", "2.4.57", ["Apache/2.4.57 (Unix)"]),
        "node 18/bin/node": (
            "node",
            "18.17.0",
            ["https://node.js/v", "node.js/v18.17.0Protocol-Version"],
        ),
        "php/bin/php": ("php", "8.1.2", ["X-Powered-By: PHP/8.1.2"]),
        "pg/bin/postgres": ("postgres", "15.3", ["postgres (PostgreSQL) 15.3"]),
        "maria/bin/mariadbd": ("mariadb", "10.11.4", ["10.11.4-MariaDB-log"]),
        "old/bin/mysqld": ("mariadb", "10.3.1", ["10.3.1-MariaDB"]),
        "ssl/bin/openssl": ("openssl", "3.0.8", ["OpenSSL 3.0.8 7 Feb 2023"]),
    }
    expected = []
    for path, (name, version, texts) in told.items():
        program(root / path, *texts)
        expected.append(OutsidePackage(PROGRAM, name, version, str(root / path)))
    # The other program of the same installation.
    program(root / "php/sbin/php-fpm", "X-Powered-By: PHP/8.1.2")
    tomcat = root / "apache-tomcat-9.0.85/RELEASE-NOTES"
    tomcat.parent.mkdir()
    tomcat.write_text("  Apache Tomcat Version 9.0.85\n  secret text\n")
    expected.append(OutsidePackage(PROGRAM, "tomcat", "9.0.85", str(tomcat)))
    inventory = collect(openssh, root)
    assert set(inventory.outside) == set(expected)
    assert len(inventory.outside) == len(expected)
    assert (inventory.packages, inventory.unknowns) == ((), ())


def test_what_states_no_comparable_version_is_not_covered(openssh, tmp_path):
    """CHK-04: a candidate, a letter or no version at all is never taken for a release."""
    root = tmp_path / "opt"
    paths = [
        program(root / "a/openssl", "OpenSSL 1.1.1k  25 Mar 2021"),
        program(root / "b/postgres", "postgres (PostgreSQL) 17rc1"),
        program(root / "c/mysqld", "mysqld 8.0.33 Source distribution"),
    ]
    paths.append(program(root / "c2/node", "node.js/v21.0.0-rc.1Protocol"))
    milestone = root / "d/RELEASE-NOTES"
    milestone.parent.mkdir()
    milestone.write_text("Apache Tomcat Version 11.0.0-M1\n")
    # Not programs, or not of the names looked for.
    program(root / "e/node", "node.js/v18.17.0", start=b"#!/bin/sh")
    program(root / "f/tool", "nginx/1.24.0")
    (root / "f/RELEASE-NOTES").write_text("Something else 1.0\n")
    inventory = collect(openssh, root)
    assert inventory.outside == ()
    listed = ", ".join(str(path) for path in [*paths, milestone])
    assert inventory.unknowns == (Unknown(UNVERSIONED, UnknownReason.NOT_COVERED, listed),)


def test_a_program_of_a_package_behind_a_link_is_left_out(openssh, tmp_path):
    """dpkg-query knows it only by the path in the package, below the link /opt (#238)."""
    program(tmp_path / "disk/gitlab/embedded/nginx", "nginx/1.24.0")
    mine = program(tmp_path / "disk/mine/nginx", "nginx/1.25.1")
    root = tmp_path / "opt"
    root.symlink_to("disk")
    (openssh.bin / "dpkg-query").write_text(
        f'#!/bin/sh\n[ "$2" = {root}/gitlab/embedded/nginx ]\n', encoding="utf-8"
    )
    (openssh.bin / "dpkg-query").chmod(0o755)
    inventory = collect(openssh, root)
    assert inventory.outside == (OutsidePackage(PROGRAM, "nginx", "1.25.1", str(mine)),)
    assert inventory.unknowns == ()


def test_a_program_the_account_may_not_read_is_unknown(openssh, tmp_path):
    path = program(tmp_path / "opt/nginx", "nginx/1.24.0")
    path.chmod(0o311)
    inventory = collect(openssh, tmp_path / "opt")
    assert inventory.unknowns == (
        Unknown(LABEL, UnknownReason.PERMISSION_DENIED, f"the scan account may not read {path}"),
    )


def test_a_failed_search_is_unknown():
    session = create_autospec(SshSession, instance=True)
    session.run.return_value = CommandResult(127, "", "")
    server = Server(
        "web1", "web1.internal", "scan", "/keys/scan", "ssh-ed25519 AAAA", 22, ("/opt",)
    )
    target = Target(server, session, create_autospec(RootReader, instance=True))
    with pytest.raises(UnknownError) as raised:
        asyncio.run(COLLECTORS["hand_installed"].collect(target, DEBIAN))
    assert raised.value.unknown.reason is UnknownReason.COLLECTION_FAILED
