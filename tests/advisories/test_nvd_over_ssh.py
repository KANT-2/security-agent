"""A deb of nginx.org's repository, collected by the OpenSSH test server and matched against NVD.

The matching tests give the collector what apt-cache prints. Here this computer's own dpkg-query
and apt-cache read a package database and repository lists made for the test, with nothing
downloaded (#201): nginx from a repository whose Release file says Origin: nginx, tini from
Docker's, which the table does not map, and a package of Debian's own.
"""

import asyncio
import gzip
import json
import platform
import shutil
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import create_autospec

import pytest

from agent.access import OperatingSystem, RootReader, SshSession, Target
from agent.advisories import NVD, AdvisoryMatcher, AdvisoryStore, NvdMatcher, NvdStore
from agent.advisories.nvd_feed_file import NvdFeedFile
from agent.packages import COLLECTORS, OutsidePackage
from agent.results import FixStatus, Status, Unknown, UnknownReason, format_report

NOW = datetime(2026, 12, 22, 9, tzinfo=UTC)
DEBIAN = OperatingSystem("debian", "12", "Debian 12", "6.1.0-21-amd64")
# Where dpkg keeps its database on a server, which apt-cache names among the repositories.
SERVER_STATUS = "/var/lib/dpkg/status"

# One installed package of each: Debian's own, nginx.org's, and Docker's.
STATUS = """\
Package: base-files
Status: install ok installed
Architecture: amd64
Version: 12.4+deb12u5
Description: Debian base system miscellaneous files

Package: nginx
Status: install ok installed
Architecture: amd64
Version: 1.26.1-1~bookworm
Description: high performance web server

Package: tini
Status: install ok installed
Architecture: amd64
Version: 0.19.0-1
Description: tiny but valid init for containers

"""

# Each repository: its address in sources.list, the origin of its Release file, its component, and
# the package it gives.
REPOSITORIES = (
    ("http://deb.debian.org/debian", "Debian", "main", ("base-files", "12.4+deb12u5")),
    ("http://nginx.org/packages/debian", "nginx", "nginx", ("nginx", "1.26.1-1~bookworm")),
    ("https://download.docker.com/linux/debian", "Docker", "stable", ("tini", "0.19.0-1")),
)

# The stand-ins run the real programs on the test's files. apt-cache names the status file it was
# given among the repositories, so its stand-in names it as a server's would be named.
DPKG_QUERY = """#!/bin/sh
DPKG_ADMINDIR=@ROOT@/dpkg exec @REAL@ "$@"
"""
APT_CACHE = """#!/bin/sh
output=$(DPKG_ADMINDIR=@ROOT@/dpkg APT_CONFIG=@ROOT@/apt.conf @REAL@ "$@")
status=$?
printf '%s\\n' "$output" | sed "s|@ROOT@/dpkg/status|@SERVER_STATUS@|"
exit $status
"""


def _lists_name(address: str, path: str) -> str:
    """The file name apt gives what it downloaded from a repository, under Dir::State::Lists."""
    return f"{address.split('://', 1)[1]}/{path}".replace("/", "_")


def packages_of(root: Path) -> None:
    """A dpkg database and apt's lists of the repositories, as apt update would leave them."""
    (root / "dpkg/info").mkdir(parents=True)
    (root / "dpkg/updates").mkdir()
    (root / "dpkg/available").touch()
    (root / "dpkg/status").write_text(STATUS)
    lists = root / "lists"
    (lists / "partial").mkdir(parents=True)
    (root / "sources.list.d").mkdir()
    (root / "preferences.d").mkdir()
    (root / "cache").mkdir()
    sources = []
    for address, origin, component, (name, version) in REPOSITORIES:
        sources.append(f"deb {address} bookworm {component}\n")
        release = (
            f"Origin: {origin}\nLabel: {origin}\nSuite: stable\nCodename: bookworm\n"
            f"Architectures: amd64\nComponents: {component}\n"
        )
        (lists / _lists_name(address, "dists/bookworm/Release")).write_text(release)
        entry = (
            f"Package: {name}\nVersion: {version}\nArchitecture: amd64\n"
            f"Filename: pool/{component}/{name}_{version}_amd64.deb\nSize: 1\n"
            f"Description: {name}\n\n"
        )
        path = f"dists/bookworm/{component}/binary-amd64/Packages"
        (lists / _lists_name(address, path)).write_text(entry)
    (root / "sources.list").write_text("".join(sources))
    (root / "apt.conf").write_text(
        f'Dir::State::status "{root}/dpkg/status";\n'
        f'Dir::State::Lists "{lists}";\n'
        f'Dir::Etc::sourcelist "{root}/sources.list";\n'
        f'Dir::Etc::sourceparts "{root}/sources.list.d";\n'
        f'Dir::Etc::preferences "{root}/preferences";\n'
        f'Dir::Etc::preferencesparts "{root}/preferences.d";\n'
        f'Dir::Cache "{root}/cache";\n'
        'Dir::Cache::pkgcache "";\n'
        'Dir::Cache::srcpkgcache "";\n'
        'APT::Architecture "amd64";\n'
        'APT::Architectures { "amd64"; };\n'
    )


def stand_ins(openssh, root: Path) -> None:
    """Put dpkg-query and apt-cache, reading the test's files, first on the server's PATH."""
    for name, script in (("dpkg-query", DPKG_QUERY), ("apt-cache", APT_CACHE)):
        real = shutil.which(name)
        if real is None:
            system = platform.freedesktop_os_release()
            if "debian" not in (system["ID"], *system.get("ID_LIKE", "").split()):
                pytest.skip(f"{name} is Debian's and Ubuntu's, and not installed here")
            pytest.fail(f"These tests need {name}, as on Debian and Ubuntu")
        script = script.replace("@ROOT@", str(root)).replace("@REAL@", real)
        script = script.replace("@SERVER_STATUS@", SERVER_STATUS)
        (openssh.bin / name).write_text(script)
        (openssh.bin / name).chmod(0o755)


def nvd_store(folder: Path, *records: dict) -> NvdStore:
    """An NvdStore holding the records, as a download of NVD's 2026 file would leave them."""
    store = NvdStore(folder / "nvd.db")
    path = folder / "nvdcve-2.0-2026.json.gz"
    path.write_bytes(gzip.compress(json.dumps({"vulnerabilities": list(records)}).encode()))
    store.write([NvdFeedFile("2026", "0" * 64, path)], NOW, wipe=False)
    return store


def nginx_cve(cve_id: str, fixed: str) -> dict:
    """A record of nginx from 1.25.0 until `fixed`, under F5's name, as NVD now gives it."""
    match = {
        "vulnerable": True,
        "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
        "versionStartIncluding": "1.25.0",
        "versionEndExcluding": fixed,
    }
    return {
        "cve": {
            "id": cve_id,
            "published": "2026-12-01T00:00:00.000",
            "lastModified": "2026-12-01T00:00:00.000",
            "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "en", "value": "A flaw."}],
            "configurations": [
                {"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [match]}]}
            ],
        }
    }


def collect(openssh, root: Path):
    server = openssh.server()

    async def run():
        async with SshSession(server) as session:
            target = Target(server, session, create_autospec(RootReader, instance=True))
            return await COLLECTORS["dpkg"].collect(target, DEBIAN)

    return asyncio.run(run())


@pytest.fixture
def server_with_nginx_org(openssh, tmp_path):
    root = tmp_path / "packages"
    packages_of(root)
    stand_ins(openssh, root)
    return openssh, root


def test_nginx_of_nginx_org_is_collected_apart_from_debian(server_with_nginx_org):
    """apt-cache tells the repositories by the Origin of their Release files (CHK-07)."""
    inventory = collect(*server_with_nginx_org)
    assert [(p.name, p.version) for p in inventory.packages] == [("base-files", "12.4+deb12u5")]
    assert inventory.outside == (
        OutsidePackage("dpkg", "nginx", "1.26.1-1~bookworm", "nginx"),
        OutsidePackage("dpkg", "tini", "0.19.0-1", "Docker"),
    )
    assert inventory.unknowns == (
        Unknown("packages from Docker", UnknownReason.NOT_COVERED, "tini"),
        Unknown("packages from nginx", UnknownReason.NOT_COVERED, "nginx"),
    )


def test_nginx_of_nginx_org_is_matched_against_nvd_and_leaves_not_checked(
    server_with_nginx_org, tmp_path
):
    """From collection to the report, without the internet or a key (#201)."""
    inventory = collect(*server_with_nginx_org)
    store = nvd_store(
        tmp_path,
        nginx_cve("CVE-2026-0001", fixed="1.26.2"),
        nginx_cve("CVE-2026-0002", fixed="1.26.1"),
    )
    matcher = AdvisoryMatcher(AdvisoryStore(tmp_path / "advisories.db"), NvdMatcher(store))
    report = matcher.match("web1", inventory)
    [finding] = report.findings
    assert (finding.advisory_id, finding.ecosystem, finding.package, finding.version) == (
        "CVE-2026-0001",
        NVD,
        "nginx",
        "1.26.1-1~bookworm",
    )
    assert (finding.fix, finding.fixed_version) == (FixStatus.UPSTREAM, "1.26.2")
    assert report.status is Status.VULNERABLE
    assert report.nvd_checked == ("nginx 1.26.1-1~bookworm",)
    # tini, which the table does not map, stays Not checked.
    assert report.not_covered == (
        Unknown("packages from Docker", UnknownReason.NOT_COVERED, "tini"),
    )
    assert "Checked against NVD: nginx 1.26.1-1~bookworm" in format_report(report)
