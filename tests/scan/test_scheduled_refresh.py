"""OPS-01, CHK-06, VUL-06: the scheduled scan against the test SSH server and a fake OSV.

The server is collected again only when it shows it may have changed. Otherwise its snapshot
is judged on new advisories, and only what is new is told. No model and no browser take part.
"""

import asyncio
from datetime import UTC, datetime
from pathlib import Path

import pytest

from agent.access import RootDecision, RootRequest, commands
from agent.advisories import OsvClient
from agent.application import Application
from agent.servers import Server

TAKEN = int(datetime.now(UTC).timestamp()) - 3 * 3600
BOOT = "cd31b777-ffa6-49f5-bffc-b3ce51cf0278"
PACKAGES = TAKEN - 86400
SSHD_LOGINS = RootRequest("web1", "sshd logins", "sshd authentication log")

DPKG = "install ok installed\topenssh-server\t1:9.2p1-2+deb12u2\topenssh\t1:9.2p1-2+deb12u2\n"
APT_POLICY = """\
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


def state(now: int, packages: int = PACKAGES) -> str:
    return f"now\t{now}\nboot\t{BOOT}\npackages\t{packages}\n"


@pytest.fixture
def app(tmp_path, database, empty_database, osv, monkeypatch):
    """The agent with no model key at all (OPS-01)."""
    for name in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GOOGLE_API_KEY", "VULN_AGENT_TASK_MODEL"):
        monkeypatch.delenv(name, raising=False)
    app = Application(tmp_path, database)
    app.scanner.updater.client = OsvClient(osv.transport)
    # Debian has data from the start, about another package.
    osv.add("Debian", osv.record("DEBIAN-CVE-2025-1", "Debian:12", "glibc", "2.36-9+deb12u4"))
    return app


@pytest.fixture
def debian(lab, app):
    """The test server as a registered Debian 12 server with openssh, running for the test.

    It answers the trust check as unchanged since its snapshot three hours ago: no session since,
    only the agent's key logged in, and the sudo rule of sshd's records in place, which the user allowed for good
    (SRV-05).
    """
    roots = Server("x", "x", "x", Path("/x"), "x").library_roots
    searched = "".join(f"#searched\t{root}\n" for root in roots)
    lab.answers |= {
        str(commands.server_state()): (0, state(TAKEN)),
        str(commands.list_dpkg_packages()): (0, DPKG),
        str(commands.list_apt_origins()): (0, APT_POLICY),
        str(commands.list_unmanaged_software()): (0, ""),
        str(commands.list_containers()): (0, ""),
        str(commands.find_known_programs(roots)): (0, searched),
        str(commands.find_python_packages(roots)): (0, searched),
        str(commands.find_npm_packages(roots)): (0, searched),
        str(commands.find_ruby_packages(roots)): (0, searched),
        str(commands.find_php_packages(roots)): (0, searched),
        str(commands.find_dotnet_packages(roots)): (0, searched),
        str(commands.find_programs(roots)): (0, searched),
        str(commands.find_java_packages(roots)): (0, searched),
        str(commands.login_sessions()): (0, ""),
        str(commands.sudo_allows(commands.sshd_logins().sudo)): (0, f"{commands.JOURNALCTL}\n"),
    }
    own = lab.authorized[0].get_fingerprint("sha256")
    lab.answers[str(commands.sshd_logins())] = (0, f"since\t{TAKEN - 600}\n{TAKEN + 5}\t{own}\n")
    with lab.serving() as server:
        app.register(server)
        app.grants.decide(SSHD_LOGINS, RootDecision.ALWAYS)
        yield lab


def scan(app, lab, capsys):
    """Run the scheduled scan once. Returns what it told the console, and whether it collected."""
    lab.commands.clear()
    asyncio.run(app.scheduled_scan.run(["console"]))
    collected = str(commands.list_dpkg_packages()) in lab.commands
    return capsys.readouterr().out, collected


def test_new_advisories_are_told_without_collecting_an_unchanged_server(app, debian, osv, capsys):
    """OPS-01, CHK-06: the snapshot is judged again on the new data, without collecting."""
    told, collected = scan(app, debian, capsys)
    assert collected and told == ""
    debian.answers[str(commands.server_state())] = (0, state(TAKEN + 3 * 3600))
    osv.change(
        "Debian", osv.record("DEBIAN-CVE-2024-6387", "Debian:12", "openssh", "1:9.2p1-2+deb12u3")
    )

    told, collected = scan(app, debian, capsys)

    assert not collected
    assert "New vulnerabilities: 1 server" in told
    assert "web1: Debian:12/openssh 1:9.2p1-2+deb12u2 (DEBIAN-CVE-2024-6387)" in told
    assert "127.0.0.1" not in told


def test_the_same_data_twice_tells_nothing_the_second_time(app, debian, osv, capsys):
    """VUL-06."""
    osv.add(
        "Debian", osv.record("DEBIAN-CVE-2024-6387", "Debian:12", "openssh", "1:9.2p1-2+deb12u3")
    )
    told, _ = scan(app, debian, capsys)
    assert "DEBIAN-CVE-2024-6387" in told
    debian.answers[str(commands.server_state())] = (0, state(TAKEN + 3 * 3600))
    told, collected = scan(app, debian, capsys)
    assert (told, collected) == ("", False)


@pytest.mark.parametrize(
    "change",
    [
        {"login_sessions": "2030-01-01T00:00:00+00:00\topen\n"},
        {"server_state": state(TAKEN + 3 * 3600, packages=PACKAGES + 60)},
        {
            "server_state": state(TAKEN + 3 * 3600).replace(
                BOOT, "0" * 8 + "-1111-2222-3333-" + "4" * 12
            )
        },
        {"sshd_logins": f"{TAKEN + 600}\tpassword\n"},
        {"sudo_allows": None},
    ],
    ids=["shell login", "packages changed", "rebooted", "login without a session", "no sudo rule"],
)
def test_a_server_that_may_have_changed_is_collected_again(app, debian, capsys, change):
    """CHK-06: a login since the snapshot, new packages, a boot, or records that cannot be read."""
    scan(app, debian, capsys)
    for name, output in change.items():
        answer = (1, "") if output is None else (0, output)
        if name == "sudo_allows":
            command = commands.sudo_allows(commands.sshd_logins().sudo)
        else:
            command = getattr(commands, name)()
        debian.answers[str(command)] = answer
    if "server_state" not in change:
        debian.answers[str(commands.server_state())] = (0, state(TAKEN + 3 * 3600))
    _, collected = scan(app, debian, capsys)
    assert collected


def test_what_could_not_be_checked_is_told_once(app, debian, capsys):
    """VUL-06 (2026-12-19): not again at every scan while it stays as it was."""
    debian.answers[str(commands.list_apt_origins())] = (1, "")
    told, _ = scan(app, debian, capsys)
    assert "Could not check: 1 server" in told
    debian.answers[str(commands.server_state())] = (0, state(TAKEN + 3 * 3600))
    told, collected = scan(app, debian, capsys)
    assert (told, collected) == ("", False)
