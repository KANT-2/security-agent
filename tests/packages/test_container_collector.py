"""Packages in running containers (CHK-07, #200). The commands run as root are answered by the same
grep on a made-up tree here: nothing runs as root, and no container is needed."""

import asyncio
import subprocess
from unittest.mock import create_autospec

import pytest

from agent.access import (
    NO_RULE,
    CommandResult,
    ContainerLists,
    OperatingSystem,
    RootReader,
    SshSession,
    Target,
    commands,
)
from agent.packages import COLLECTORS, CONTAINER, PROGRAM, OutsidePackage, Package
from agent.results import Unknown, UnknownError, UnknownReason
from agent.servers import Server

SERVER = Server("web1", "web1.internal", "scan", "/keys/scan", "ssh-ed25519 AAAA")
HOST = OperatingSystem("ubuntu", "24.04", "Ubuntu 24.04", "6.8.0-40-generic")
WEB, OLD, BARE, RPM = ("a" * 64, "b" * 64, "c" * 64, "d" * 64)
STATUS = """\
Package: libc6
Status: install ok installed
Maintainer: Someone <secret@example.test>
Source: glibc
Version: 2.36-9+deb12u4
Description: C library
 Package: not a package

Package: libpam0g
Status: install ok installed
Source: pam (1.5.2-6)
Version: 1.5.2-6+b1

Package: linux-libc-dev
Status: install ok installed
Source: linux
Version: 6.1.90-1

Package: curl
Status: deinstall ok config-files
Version: 7.88.1-10

Package: nginx
Status: install ok installed
Version: 1.25.3-1~bookworm

Package: tini
Status: install ok installed
Version: 0.19-1~debian.12~bookworm
"""
APK = """\
C:Q1secret=
P:libcrypto3
V:3.1.4-r5
o:openssl

P:busybox
V:1.36.1-r15
o:busybox
"""


def put(root, path, text):
    (root / path).parent.mkdir(parents=True, exist_ok=True)
    (root / path).write_text(text)


@pytest.fixture
def host(tmp_path):
    """A server's /var/lib/docker/overlay2 with containers, and files a container must not reach."""
    stores = tmp_path / "root"

    def container(name, os_release, store=commands.DOCKER_LAYERS):
        root = stores / store.lstrip("/") / name / "merged"
        put(root, "usr/lib/os-release", os_release)
        (root / "etc").mkdir()
        (root / "etc/os-release").symlink_to("../usr/lib/os-release")
        return root

    web = container(WEB, 'PRETTY_NAME="Debian"\nID=debian\nVERSION_ID="12"\n')
    put(web, "var/lib/dpkg/status", STATUS)
    put(web, "app/status", "Package: decoy\nVersion: 1\n")
    # A layer of an image, and links out of the container.
    put(web.parent / "diff", "var/lib/dpkg/status", "Package: layer\nVersion: 1\n")
    put(tmp_path, "server/status", "Package: secret\n")
    (web / "etc/status").symlink_to(tmp_path / "server/status")
    (web / "var/lib/linked").symlink_to(tmp_path / "server")
    old = container(OLD, "ID=alpine\nVERSION_ID=3.19.1\n")
    put(old, "lib/apk/db/installed", APK)
    container(RPM, 'ID="rocky"\nVERSION_ID="9.3"\n')
    return stores


def searched(arguments):
    return subprocess.run(arguments, capture_output=True, text=True, check=False)


class Answers:
    """What the server answers to each command, as root or not."""

    def __init__(self, host, listing, names=True):
        self.host, self.listing, self.names = host, listing, names
        self.asked = []

    async def as_root(self, request, command):
        assert request == ContainerLists.request("web1")
        self.asked.append(command)
        rule = command.sudo
        if rule[0] == commands.GREP and rule[-1] in commands.CONTAINER_STORES:
            here = str(self.host) + rule[-1]
            done = searched([*rule[:-1], here])
            return CommandResult(done.returncode, done.stdout.replace(str(self.host), ""), "")
        if not self.names:
            raise UnknownError("containers", UnknownReason.ROOT_REQUIRED, NO_RULE)
        if command == commands.docker_layers():
            lines = (
                f"{commands.DOCKER_MOUNTS}/{'1' * 63}{n}/mount-id\0{layer}\n"
                for n, layer in enumerate((WEB, OLD, BARE, RPM))
            )
            return CommandResult(0, "".join(lines), "")
        assert command == commands.docker_containers()
        images = ("web%nginx:1.25", "old,x/db%docker.io/alpine:3.19", "bare%tool", "el%rocky:9")
        lines = (f"{'1' * 63}{n}%{image}\n" for n, image in enumerate(images))
        return CommandResult(0, "".join(lines), "")


def collect(answers):
    session = create_autospec(SshSession, instance=True)
    session.run.return_value = CommandResult(0, answers.listing, "")
    reader = create_autospec(RootReader, instance=True)
    reader.run.side_effect = answers.as_root
    found = asyncio.run(COLLECTORS["containers"].collect(Target(SERVER, session, reader), HOST))
    session.run.assert_called_once_with(commands.list_containers())
    return found


def mounts(*containers, store=commands.DOCKER_LAYERS):
    return "runtime\t/var/lib/docker\n" + "".join(
        f"mount\t{store}/{container}/merged\n" for container in containers
    )


BESIDES = Unknown(
    "in containers, besides distribution packages",
    UnknownReason.NOT_COVERED,
    "language libraries, programs outside the package manager, stopped containers and images",
)


def test_packages_of_running_containers_are_listed_with_their_container(host):
    inventory = collect(Answers(host, mounts(WEB, OLD, BARE, RPM)))
    web, old = f"{CONTAINER}web (nginx:1.25)", f"{CONTAINER}old (alpine:3.19)"
    # By source, as OSV lists them. No kernel files, nothing that is only configured, no layer, no
    # file of another place, and nothing links lead to.
    assert inventory.packages == (
        Package("Alpine:v3.19", "busybox", "1.36.1-r15", old),
        Package("Alpine:v3.19", "openssl", "3.1.4-r5", old),
        Package("Debian:12", "glibc", "2.36-9+deb12u4", web),
        Package("Debian:12", "pam", "1.5.2-6", web),
    )
    # nginx.org's nginx is matched against NVD.
    assert inventory.outside == (OutsidePackage(PROGRAM, "nginx", "1.25.3-1~bookworm", web),)
    assert inventory.unknowns == (
        BESIDES,
        Unknown(
            "containers without a package list that can be read",
            UnknownReason.NOT_COVERED,
            ("bare (tool): no distribution, el (rocky:9): its list, such as rpm's, is not read"),
        ),
        Unknown(
            "packages of other repositories in containers",
            UnknownReason.NOT_COVERED,
            "tini in web (nginx:1.25)",
        ),
    )


def test_nothing_but_names_and_versions_leaves_the_containers(host):
    """SEC-04: grep keeps the lines, before anything is sent."""
    answers = Answers(host, mounts(WEB, OLD))
    printed = asyncio.run(
        answers.as_root(
            ContainerLists.request("web1"), commands.container_packages(commands.DOCKER_LAYERS)
        )
    ).stdout
    assert "Package: libc6" in printed
    assert "secret" not in printed
    assert "Description" not in printed


def test_containers_without_names_go_by_their_id(host):
    inventory = collect(Answers(host, mounts(OLD), names=False))
    assert {p.location for p in inventory.packages if p.name == "openssl"} == {
        f"{CONTAINER}{OLD[:12]}"
    }


def test_a_files_name_cannot_pose_as_another_container(host):
    """SEC-06: whoever is in one container can name files with line breaks in it."""
    web = host / commands.DOCKER_LAYERS.lstrip("/") / WEB / "merged"
    forged = f"var\n{commands.DOCKER_LAYERS}/{OLD}/merged/lib/apk/db/installed"
    put(web, forged, "P:forged\nV:1-r0\n")
    inventory = collect(Answers(host, mounts(WEB, OLD)))
    assert "forged" not in {package.name for package in inventory.packages}


def test_kubernetes_containers_are_read_where_containerd_mounts_them(host):
    root = host / commands.CONTAINERD_TASKS.lstrip("/") / "k8s.io" / OLD / "rootfs"
    put(root, "etc/os-release", "ID=alpine\nVERSION_ID=3.20.3\n")
    put(root, "usr/lib/apk/db/installed", APK)
    listing = f"mount\t{commands.CONTAINERD_TASKS}/k8s.io/{OLD}/rootfs\n"
    answers = Answers(host, listing)
    assert {(p.ecosystem, p.location) for p in collect(answers).packages} == {
        ("Alpine:v3.20", f"{CONTAINER}{OLD[:12]}")
    }
    assert answers.asked == [commands.container_packages(commands.CONTAINERD_TASKS)]


def test_podman_containers_go_by_their_names():
    listing = f"runtime\t/var/lib/containers\nmount\t{commands.PODMAN_LAYERS}/{WEB}/merged\n"
    root = f"{commands.PODMAN_LAYERS}/{WEB}/merged"
    given = {
        commands.container_packages(commands.PODMAN_LAYERS): (
            f"{root}/etc/os-release\0ID=alpine\n{root}/etc/os-release\0VERSION_ID=3.20.3\n"
            f"{root}/lib/apk/db/installed\0P:zlib\n{root}/lib/apk/db/installed\0V:1.3.1-r1\n"
        ),
        commands.podman_containers(): f"{'e' * 64}%shop%docker.io/library/alpine:3.20\n",
        commands.podman_mounts(): f"{'e' * 12}  {root}\n",
    }
    answers = Answers(None, listing)

    async def as_root(_, command):
        return CommandResult(0, given[command], "")

    answers.as_root = as_root
    place = f"{CONTAINER}shop (library/alpine:3.20)"
    assert collect(answers).packages == (Package("Alpine:v3.20", "zlib", "1.3.1-r1", place),)


def test_without_leave_or_a_rule_containers_are_not_covered():
    """2026-12-17: a server with containers is not unknown for them alone."""
    answers = Answers(None, mounts(WEB))

    async def refused(request, _):
        raise UnknownError(request.fact, UnknownReason.ROOT_REQUIRED, NO_RULE)

    answers.as_root = refused
    detail = "Docker: running containers need root (no sudo rule)"
    assert collect(answers).unknowns == (
        Unknown("containers and images", UnknownReason.NOT_COVERED, detail),
    )


def test_a_reading_that_was_allowed_and_failed_is_unknown():
    answers = Answers(None, mounts(WEB))

    async def failed(*_):
        return CommandResult(2, "", "")

    answers.as_root = failed
    unknown = Unknown("containers", UnknownReason.COLLECTION_FAILED, "grep exited with 2")
    assert unknown in collect(answers).unknowns


def test_without_running_containers_root_is_not_used():
    answers = Answers(None, "runtime\t/var/lib/docker\n")
    assert collect(answers).unknowns == (
        Unknown("containers and images", UnknownReason.NOT_COVERED, "Docker"),
    )
    assert answers.asked == []
    assert collect(Answers(None, "")).unknowns == ()


def test_containers_in_another_place_are_told():
    answers = Answers(None, f"mount\t/data/docker/overlay2/{WEB}/merged\n")
    [unknown] = collect(answers).unknowns
    assert (unknown.reason, unknown.detail) == (UnknownReason.NOT_COVERED, "1")
    assert answers.asked == []


def test_only_the_known_stores_are_read():
    with pytest.raises(ValueError):
        commands.container_packages("/etc")


def test_the_listing_reads_this_computers_mounts():
    command = commands.list_containers()
    done = subprocess.run(command.arguments, capture_output=True, text=True, check=True)
    assert all(line.startswith(("runtime\t", "mount\t")) for line in done.stdout.splitlines())


def test_what_a_container_writes_wrong_is_counted_and_not_shown(host):
    """CHK-04, SEC-06: an entry without a usable name says nothing, and is not passed over."""
    web = host / commands.DOCKER_LAYERS.lstrip("/") / WEB / "merged"
    entry = "Package: <b>x</b>\nStatus: install ok installed\nVersion: 1-1~bookworm\n\n"
    put(web, "var/lib/dpkg/status", entry + STATUS)
    inventory = collect(Answers(host, mounts(WEB)))
    detail = "1 entries of the package lists could not be read"
    unknown = Unknown("Packages in containers", UnknownReason.INCOMPLETE, detail)
    assert unknown in inventory.unknowns
    assert "<b>" not in str(inventory)


def test_a_store_without_a_rule_is_told_beside_one_that_was_read(host):
    answers = Answers(host, mounts(OLD) + f"mount\t{commands.PODMAN_LAYERS}/{WEB}/merged\n")
    allowed = answers.as_root

    async def docker_only(request, command):
        if command == commands.container_packages(commands.PODMAN_LAYERS):
            raise UnknownError(request.fact, UnknownReason.ROOT_REQUIRED, NO_RULE)
        return await allowed(request, command)

    answers.as_root = docker_only
    inventory = collect(answers)
    assert inventory.packages
    assert "containers and images" in {unknown.subject for unknown in inventory.unknowns}
