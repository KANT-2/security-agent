"""SRV-05: the sudo rules, and the commands they let run as root. Run here: never on a server."""

import shlex
import shutil
import subprocess
from pathlib import Path

import pytest

from agent.access import SUDO_FILE, SshdLogins, commands, render_sudo_rules, sudo_rules
from agent.servers import Server

SERVER = Server("web1", "web1.internal", "scan", Path("/keys/scan"), "ssh-ed25519 AAAA")
FILES = ["/etc/shadow", "/etc/passwd", "/etc/shadow"]
OWN = "SHA256:" + "a" * 43
OTHER = "SHA256:" + "b" * 43

# What journalctl prints of sshd's records since this boot, with user names and addresses.
JOURNAL = f"""1797600000.000001 web1 sshd[700]: Server listening on 0.0.0.0 port 22.
1797656000.123456 web1 sshd[811]: Accepted publickey for scan from 192.0.2.9 port 50022 ssh2: ED25519 {OWN}
1797656100.000001 web1 sshd[812]: Failed password for alice from 203.0.113.7 port 4242 ssh2
1797656200.000001 web1 sshd[813]: Invalid user admin from 203.0.113.7 port 4243
1797656250.000001 web1 sshd[816]: Connection closed by authenticating user Accepted for x 203.0.113.7
1797656300.500000 web1 sshd-session[814]: Accepted publickey for alice from 203.0.113.7 port 4244 ssh2: RSA {OTHER}
1797656400.000001 web1 sshd[815]: Accepted password for bob from 198.51.100.2 port 5000 ssh2
"""


PROGRAMS = (
    commands.SSHD,
    commands.JOURNALCTL,
    commands.STAT,
    commands.GREP,
    commands.DOCKER,
    commands.PODMAN,
    commands.FIND,
)


def rule_lines(text):
    return [line for line in text.splitlines() if line and not line.startswith("#")]


def test_each_rule_names_one_program_and_all_its_arguments():
    """No wildcard, an absolute path, and the arguments the agent passes, exactly."""
    text = render_sudo_rules(SERVER, FILES)
    lines = rule_lines(text)
    assert lines[0] == "Defaults:scan !requiretty"
    rules = sudo_rules(FILES, SERVER.library_roots)
    assert len(lines[1:]) == len(rules) == 18
    for line, rule in zip(lines[1:], rules, strict=True):
        prefix = "scan ALL=(root) NOPASSWD: "
        assert line.startswith(prefix)
        command = line.removeprefix(prefix)
        assert not set(command) & set("?[]!,"), line
        # sudo takes `\\*` for the character: no rule has a wildcard.
        assert "*" not in command.replace("\\*", ""), line
        assert ":" not in command.replace("\\:", ""), line
        assert not rule[1].startswith("^"), line
        assert command.replace("\\=", "=").replace("\\:", ":").replace("\\*", "*") == " ".join(rule)
        assert rule[0] in PROGRAMS
    # Containers are read by grep alone, which prints lines of the keys it is given and follows no
    # link (-r, not -R), and asked for by the names and images of those that run.
    assert [rule for rule in rules[2:10] if rule[0] != commands.GREP] == [
        (commands.DOCKER, "ps", "--no-trunc", "--format", "{{.ID}}%{{.Names}}%{{.Image}}"),
        (commands.PODMAN, "ps", "--no-trunc", "--format", "{{.ID}}%{{.Names}}%{{.Image}}"),
        (commands.PODMAN, "mount"),
    ]
    assert all(rule[1] == "-r" and "-e" in rule for rule in rules if rule[0] == commands.GREP)
    # Each search place once, for names alone: find runs, deletes and writes nothing.
    searches = rules[10:16]
    assert [rule[1] for rule in searches] == sorted(SERVER.library_roots)
    assert all(rule[0] == commands.FIND and rule[-1] == "-print0" for rule in searches)
    assert not {"-exec", "-delete", "-fprint", "-L"} & {word for rule in searches for word in rule}
    # Each file once, and only its attributes: nothing reads a server file's contents as root.
    assert [rule[-1] for rule in rules[16:]] == ["/etc/passwd", "/etc/shadow"]
    assert {rule[0] for rule in rules[16:]} == {commands.STAT}
    # The address is not needed, so it is not in them.
    assert "web1.internal" not in text
    assert SUDO_FILE in text


@pytest.mark.skipif(not shutil.which("visudo"), reason="needs visudo to check the syntax")
def test_visudo_takes_the_rules():
    text = render_sudo_rules(SERVER, FILES)
    check = subprocess.run(
        ["visudo", "-cf", "-"], input=text, text=True, capture_output=True, check=False
    )
    assert check.returncode == 0, check.stderr


def test_every_command_run_as_root_runs_its_rule_through_sudo():
    """What runs is what the rule allows: sudo -n, the program and every argument."""
    for command in (
        commands.sshd_settings(),
        commands.sshd_logins(),
        commands.root_file_status("/etc/shadow"),
        *(commands.container_packages(store) for store in commands.CONTAINER_STORES),
        commands.docker_layers(),
        commands.docker_containers(),
        commands.podman_containers(),
        commands.podman_mounts(),
        commands.root_library_names("/home"),
    ):
        assert command.sudo in sudo_rules(["/etc/shadow"], ["/home", "/srv/a b"])
        words = ("sudo", "-n", *command.sudo)
        if command.arguments[:2] == ("sh", "-c"):
            assert shlex.join(words) in command.arguments[2]
        else:
            assert command.arguments == ("env", "LC_ALL=C", *words)


@pytest.mark.parametrize("path", ["/etc/a b", "/etc/*", "/etc/a,b", "/etc/x=y", "/etc/a\\b", "etc"])
def test_a_file_no_rule_can_name_is_refused(path):
    with pytest.raises(ValueError):
        commands.root_file_status(path)
    with pytest.raises(ValueError):
        render_sudo_rules(SERVER, [path])


@pytest.mark.parametrize("user", ["scan ALL=(ALL) ALL", "Scan", "a\nb", "%admin"])
def test_a_user_sudo_would_not_read_as_it_is_is_refused(user):
    with pytest.raises(ValueError):
        render_sudo_rules(Server("web1", "web1.internal", user, Path("/k"), "x"), [])


@pytest.fixture
def server_shell(tmp_path):
    """Run a command's script here, with a sudo that answers as the server would.

    The sudo records its arguments and prints JOURNAL for exactly the journalctl rule. Other
    programs are this computer's.
    """
    bin = tmp_path / "bin"
    bin.mkdir()
    rule = shlex.join(commands.sshd_logins().sudo)
    (bin / "sudo").write_text(
        f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{tmp_path}/calls"\n'
        f'if [ "$*" = "-n {rule}" ]; then cat "{tmp_path}/journal"; exit 0; fi\n'
        'echo "sudo: a password is required" >&2\nexit 1\n'
    )
    (bin / "sudo").chmod(0o755)
    (tmp_path / "journal").write_text(JOURNAL)

    def run(command):
        assert command.arguments[:2] == ("sh", "-c")
        return subprocess.run(
            ["sh", "-c", command.arguments[2]],
            capture_output=True,
            text=True,
            check=False,
            env={"PATH": f"{bin}:/usr/bin:/bin"},
        )

    run.folder = tmp_path
    return run


def test_only_times_and_keys_of_sshd_logins_leave_the_server(server_shell):
    """CHK-06: journalctl runs as root for sshd's records only; awk, run as the scan account,
    keeps the time of the first record and the time and key of each accepted login."""
    result = server_shell(commands.sshd_logins())
    assert result.returncode == 0, result.stderr
    for word in ("alice", "bob", "scan", "203.0.113.7", "192.0.2.9", "Failed", "Invalid"):
        assert word not in result.stdout
    logins = SshdLogins.parse(result.stdout.splitlines())
    assert logins.since.timestamp() == 1797600000
    assert [key for _, key in logins.logins] == [OWN, OTHER, "password"]
    calls = (server_shell.folder / "calls").read_text().splitlines()
    assert calls == ["-n " + shlex.join(commands.sshd_logins().sudo)]


def test_a_journal_that_cannot_be_read_is_not_taken_for_no_logins(server_shell):
    """CHK-04: the agent then does not trust the snapshot."""
    (server_shell.folder / "bin" / "sudo").write_text(
        "#!/bin/sh\necho 'No journal files' >&2\nexit 1\n"
    )
    assert server_shell(commands.sshd_logins()).returncode != 0


def test_a_refusal_by_sudo_shows_as_one(server_shell):
    """The reader tells a missing rule from a failed read by sudo's own message (SRV-05)."""
    (server_shell.folder / "journal").unlink()
    (server_shell.folder / "bin" / "sudo").write_text(
        "#!/bin/sh\necho 'sudo: a password is required' >&2\nexit 1\n"
    )
    result = server_shell(commands.sshd_logins())
    assert result.returncode != 0
    assert result.stderr.startswith("sudo:")
