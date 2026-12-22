"""SEC-06, OPS-01: what one server answers never keeps the others from being scanned and told.

Two servers on this computer answer as Debian servers do, and one of them answers with something
made to break the code that reads, keeps or judges it. The stores and the database are real.
"""

import asyncio
import json
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from agent.access import commands
from agent.advisories import OsvClient
from agent.application import Application
from agent.results import Status
from agent.servers import Server

NOW = int(datetime.now(UTC).timestamp()) - 3600
BOOT = "cd31b777-ffa6-49f5-bffc-b3ce51cf0278"
STATE = f"now\t{NOW}\nboot\t{BOOT}\npackages\t{NOW - 9}\n"
SYSTEM = '6.1.0-21-amd64\nID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian 12"\n'
DPKG = "install ok installed\topenssh-server\t1:9.2p1-2+deb12u2\topenssh\t1:9.2p1-2+deb12u2\n"
APT = """\
Package files:
 500 http://deb.debian.org/debian bookworm/main amd64 Packages
     release v=12.5,o=Debian,a=stable,n=bookworm,l=Debian,c=main,b=amd64
Pinned packages:
#installed
openssh-server:
  Installed: 1:9.2p1-2+deb12u2
  Version table:
 *** 1:9.2p1-2+deb12u2 500
        500 http://deb.debian.org/debian bookworm/main amd64 Packages
"""
ROOTS = Server("x", "x", "x", Path("/x"), "x").library_roots
SEARCHED = "".join(f"#searched\t{root}\n" for root in ROOTS)
OPENSSH = "DEBIAN-CVE-2024-6387"


def npm(name="x", version="1.0.0", folder="/home/bob"):
    """The npm search of a server where someone installed one package of their own."""
    text = json.dumps({"name": name, "version": version})
    return f"\x1e{folder}/node_modules/x/package.json\n{text}\n\x1e\n{SEARCHED}"


# What the server answers, and what its report then says it could not check.
HOSTILE = {
    "a NUL in a version": ({"npm": npm(version="1.0\0")}, "npm packages"),
    "half of a surrogate pair": ({"npm": npm(version="1\ud800")}, "npm packages"),
    "a name too long for an index": ({"npm": npm(name=f"@{'x' * 16_000}/x")}, "npm packages"),
    "a place too long for an index": (
        {"npm": npm(folder="/home/" + "/".join(["b" * 200] * 12))},
        "npm packages",
    ),
    "a line break in a version": ({"npm": npm(version="1.0\n- db1: ok")}, "npm packages"),
    "a clock no time can hold": ({"state": STATE.replace(str(NOW), "9" * 20)}, None),
    "a clock in other digits": ({"state": STATE.replace(str(NOW), "²" * 10)}, None),
    "a release no number can hold": (
        {"system": SYSTEM.replace('"12"', "1" * 5000)},
        "the operating system",
    ),
}


def answers(npm=SEARCHED, state=STATE, system=SYSTEM):
    given = {
        commands.os_release(): system,
        commands.server_state(): state,
        commands.list_dpkg_packages(): DPKG,
        commands.list_apt_origins(): APT,
        commands.list_unmanaged_software(): "",
        commands.list_containers(): "",
        commands.find_python_packages(ROOTS): SEARCHED,
        commands.find_npm_packages(ROOTS): npm,
        commands.find_ruby_packages(ROOTS): SEARCHED,
        commands.find_php_packages(ROOTS): SEARCHED,
        commands.find_dotnet_packages(ROOTS): SEARCHED,
        commands.find_programs(ROOTS): SEARCHED,
        commands.find_java_packages(ROOTS): SEARCHED,
        commands.find_known_programs(ROOTS): SEARCHED,
        commands.login_sessions(): "",
    }
    return {str(command): (0, output) for command, output in given.items()}


@pytest.fixture
def app(tmp_path, database, empty_database, osv):
    app = Application(tmp_path / "data", database)
    app.scanner.updater.client = OsvClient(osv.transport)
    osv.add("Debian", osv.record(OPENSSH, "Debian:12", "openssh", "1:9.2p1-2+deb12u3"))
    osv.add("npm", osv.record("GHSA-1", "npm", "lodash", "4.17.21"))
    return app


@pytest.mark.parametrize("hostile", HOSTILE)
def test_one_server_never_stops_the_scan_of_the_others(app, new_lab, tmp_path, capsys, hostile):
    given, unknown = HOSTILE[hostile]
    bad, good = new_lab(tmp_path / "bad"), new_lab(tmp_path / "good")
    bad.answers, good.answers = answers(**given), answers()
    with bad.serving() as one, good.serving() as two:
        app.register(replace(one, name="web1"))
        app.register(replace(two, name="db1"))
        first = {r.server: r for r in asyncio.run(app.scheduled_scan.run(["console"]))}
        told = capsys.readouterr().out
        again = {r.server: r for r in asyncio.run(app.scheduled_scan.run(["console"]))}

    for reports in (first, again):
        assert [f.advisory_id for f in reports["db1"].findings] == [OPENSSH]
        assert reports["db1"].unknowns == ()
        subjects = [u.subject for u in reports["web1"].unknowns]
        assert subjects == ([unknown] if unknown else [])
    lines = [line for line in told.splitlines() if line.startswith("- db1: ")]
    assert lines == [
        f"- db1: Debian:12/openssh 1:9.2p1-2+deb12u2 ({OPENSSH}), fixed in 1:9.2p1-2+deb12u3"
    ]
    # Its own distribution packages are still judged, unless its system could not be told.
    judged = [f.advisory_id for f in first["web1"].findings]
    assert judged == ([] if unknown == "the operating system" else [OPENSSH])
    assert first["db1"].status is Status.VULNERABLE
