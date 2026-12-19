"""SRV-05: the read helper, run here with a temporary allow list: never on a real server."""

import os
import pwd
import shutil
import subprocess
from pathlib import Path

import pytest

from agent.access import SshdLogins, commands, render_root_helper
from agent.access.commands import ROOT_HELPER
from agent.servers import Server

SERVER = Server("web1", "web1.internal", "scan", Path("/keys/scan"), "ssh-ed25519 AAAA")
OWN = "SHA256:" + "a" * 43
OTHER = "SHA256:" + "b" * 43

# What journalctl prints: the boot's first record for any call, sshd's records when asked for them.
JOURNAL = f"""#!/bin/sh
printf '%s\\n' "$*" >> "$(dirname "$0")/calls"
case "$*" in
  *_COMM=sshd*) cat <<'OUT'
1797656000.123456 web1 sshd[811]: Accepted publickey for scan from 192.0.2.9 port 50022 ssh2: ED25519 {OWN}
1797656100.000001 web1 sshd[812]: Failed password for alice from 203.0.113.7 port 4242 ssh2
1797656200.000001 web1 sshd[813]: Invalid user admin from 203.0.113.7 port 4243
1797656300.500000 web1 sshd-session[814]: Accepted publickey for alice from 203.0.113.7 port 4244 ssh2: RSA {OTHER}
1797656400.000001 web1 sshd[815]: Accepted password for bob from 198.51.100.2 port 5000 ssh2
OUT
  ;;
  *) echo '1797600000.000001 web1 kernel: Linux version 6.1.0-21-amd64' ;;
esac
"""


@pytest.fixture
def helper(tmp_path):
    """Run the rendered helper with an allow list in tmp_path and a fake journalctl.

    Only its two paths are changed: the allow list, and PATH, so the fake journalctl comes first.
    """
    installer = render_root_helper(SERVER)
    script = installer.split("<<'VULN_AGENT_HELPER'\n", 1)[1].split("VULN_AGENT_HELPER\n", 1)[0]
    bin = tmp_path / "bin"
    bin.mkdir()
    (bin / "journalctl").write_text(JOURNAL)
    (bin / "journalctl").chmod(0o755)
    allow = tmp_path / "read-allow"
    allow.write_text("")
    script = script.replace("ALLOW=/etc/vuln-agent/read-allow", f"ALLOW={allow}")
    script = script.replace("PATH=/usr/sbin:/usr/bin:/sbin:/bin", f"PATH={bin}:/usr/bin:/bin")
    path = tmp_path / "vuln-agent-read"
    path.write_text(script)

    def run(*arguments):
        return subprocess.run(
            ["sh", str(path), *arguments], capture_output=True, text=True, check=False
        )

    run.allow = allow
    run.bin = bin
    return run


def helper_arguments(command):
    """What the agent passes to the helper, without the sudo that runs it."""
    assert command.arguments[:3] == ("sudo", "-n", ROOT_HELPER)
    return command.arguments[3:]


@pytest.mark.parametrize("path", ["/etc/../root/.bashrc", "/allowed/link-to-outside"])
def test_paths_outside_the_allow_list_are_refused(helper, tmp_path, path):
    """The real path is compared, after following symbolic links."""
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    (allowed / "app.conf").write_text("port = 8080\n")
    outside = tmp_path / "outside.conf"
    outside.write_text("secret = 1\n")
    (allowed / "link-to-outside").symlink_to(outside)
    helper.allow.write_text(f"{allowed / 'app.conf'}\n/etc/passwd\n")
    path = path.replace("/allowed", str(allowed))
    for command in (commands.read_root_file, commands.root_file_status):
        result = helper(*helper_arguments(command(path)))
        assert result.returncode == commands.ROOT_HELPER_REFUSED
        assert result.stdout == ""
    assert helper(*helper_arguments(commands.read_root_file(str(allowed / "app.conf")))).stdout == (
        "port = 8080\n"
    )
    # A link to an allowed file is the allowed file.
    (allowed / "link-in").symlink_to(allowed / "app.conf")
    assert helper("read", str(allowed / "link-in")).returncode == 0


def test_a_file_swapped_between_the_check_and_the_read_is_not_read(helper, tmp_path):
    """Someone who can change a folder above the file could swap it for a link in between: the
    helper reads only the file it opened if that is the file it checked."""
    conf = tmp_path / "app.conf"
    conf.write_text("port = 8080\n")
    helper.allow.write_text(f"{conf}\n")
    # What the system says of the file opened: another file than the one checked.
    readlink = helper.bin / "readlink"
    readlink.write_text(
        f'#!/bin/sh\ncase "$1" in /proc/*) echo /etc/shadow ;; *) exec {shutil.which("readlink")} "$@" ;; esac\n'
    )
    readlink.chmod(0o755)
    result = helper(*helper_arguments(commands.read_root_file(str(conf))))
    assert (result.returncode, result.stdout) == (commands.ROOT_HELPER_REFUSED, "")


def test_only_regular_files_are_read(helper, tmp_path):
    """Not a device or a folder, even on the allow list."""
    helper.allow.write_text(f"/dev/zero\n{tmp_path}\n")
    for path in ("/dev/zero", str(tmp_path)):
        result = helper(*helper_arguments(commands.read_root_file(path)))
        assert result.returncode == commands.ROOT_HELPER_REFUSED


def test_contents_of_secret_files_are_refused(helper, tmp_path):
    """Even when the file is on the allow list. Its attributes are still read."""
    app = tmp_path / "app"
    app.mkdir()
    (app / ".env").write_text("TOKEN=hunter2\n")
    (app / "settings").symlink_to(app / ".env")
    helper.allow.write_text(f"{app / '.env'}\n")
    for path in (app / ".env", app / "settings"):
        result = helper(*helper_arguments(commands.read_root_file(str(path))))
        assert result.returncode == commands.ROOT_HELPER_REFUSED
        assert "hunter2" not in result.stdout + result.stderr
    status = helper(*helper_arguments(commands.root_file_status(str(app / ".env"))))
    mode, uid, _, owner, _, kind = status.stdout.split(" ", 5)
    me = pwd.getpwuid(os.getuid()).pw_name
    assert (mode, uid, owner, kind) == ("644", str(os.getuid()), me, "regular file\n")


def test_the_journal_gives_only_sshd_records(helper):
    """The helper reads sshd's authentication records from the journal, and no other service's.

    CHK-06: only times and keys come out, never a user name or an address.
    """
    result = helper(*helper_arguments(commands.sshd_logins()))
    assert result.returncode == 0
    for word in ("alice", "bob", "scan", "203.0.113.7", "192.0.2.9", "Failed", "Invalid"):
        assert word not in result.stdout
    logins = SshdLogins.parse(result.stdout.splitlines())
    assert logins.since.timestamp() == 1797600000
    assert [key for _, key in logins.logins] == [OWN, OTHER, "password"]
    calls = (helper.bin / "calls").read_text().splitlines()
    assert calls == [
        "-b -q --no-pager -o short-unix",
        "-b -q --no-pager -o short-unix _COMM=sshd _COMM=sshd-session _COMM=sshd-auth",
    ]


def test_a_journal_that_cannot_be_read_is_not_taken_for_no_logins(helper):
    """CHK-04: the agent then does not trust the snapshot."""
    (helper.bin / "journalctl").write_text("#!/bin/sh\nexit 1\n")
    assert helper("sshd-logins").returncode != 0


@pytest.mark.parametrize(
    "arguments",
    [
        (),
        ("write", "/etc/passwd"),
        ("version", "x"),
        ("read",),
        ("read", "-n", "/etc/passwd"),
        ("read", "etc/passwd"),
        ("sshd-logins", "-f"),
    ],
)
def test_anything_else_is_refused(helper, arguments):
    result = helper(*arguments)
    assert result.returncode == commands.ROOT_HELPER_REFUSED
    assert helper(*helper_arguments(commands.root_helper_version())).stdout == "1\n"


def test_the_installer_names_the_account_and_the_helper_only():
    """The sudo rule has no wildcard, and the script is valid sh for the administrator to run."""
    installer = render_root_helper(SERVER)
    rule = installer.split("<<'VULN_AGENT_SUDO'\n", 1)[1].split("VULN_AGENT_SUDO\n", 1)[0]
    assert rule == (
        f"Defaults!{ROOT_HELPER} !requiretty\nscan ALL=(root) NOPASSWD: {ROOT_HELPER}\n"
    )
    assert "*" not in rule
    assert subprocess.run(["sh", "-n"], input=installer, text=True, check=False).returncode == 0
    # The address is not needed, so it is not in it.
    assert "web1.internal" not in installer
    if shutil.which("visudo"):
        check = subprocess.run(
            ["visudo", "-cf", "-"], input=rule, text=True, capture_output=True, check=False
        )
        assert check.returncode == 0, check.stderr


@pytest.mark.parametrize("user", ["scan ALL=(ALL) ALL", "Scan", "a\nb", "%admin"])
def test_a_user_sudo_would_not_read_as_it_is_is_refused(user):
    with pytest.raises(ValueError):
        render_root_helper(Server("web1", "web1.internal", user, Path("/k"), "x"))
