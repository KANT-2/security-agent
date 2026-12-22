import asyncio
import hashlib
import os
import socket
import stat
import sys
import time
import zipfile
from dataclasses import replace
from pathlib import Path
from unittest.mock import create_autospec

import asyncssh
import pytest

from agent.access import (
    OperatingSystem,
    ReadCommand,
    RootGrantStore,
    SshdSettings,
    SshSession,
    commands,
)
from agent.probes import FactCatalog, FactSpec, FactType
from agent.probes.file_probe import FILE_KINDS
from agent.results import UnknownError, UnknownReason
from agent.snapshots import Collector

SLEEP = ReadCommand(("sleep", "600"), 0.5)
# Windows answers a refused connection only after about two seconds of retries; Linux at once.
REFUSAL_SECONDS = 5.0


async def _detect(server):
    async with SshSession(server) as session:
        return await OperatingSystem.detect(session)


async def _failure(server, command=None):
    """The Unknown a session raises for its first command."""
    async with SshSession(server) as session:
        with pytest.raises(UnknownError) as raised:
            if command is None:
                await OperatingSystem.detect(session)
            else:
                await session.run(command)
    return raised.value.unknown


def _public(key):
    return key.export_public_key("openssh").decode().strip()


def test_registered_server_is_read_with_its_key(lab):
    system = lab.run(_detect)
    assert system == OperatingSystem(
        "debian", "12", "Debian GNU/Linux 12 (bookworm)", "6.1.0-21-amd64"
    )
    assert lab.commands == [
        "sh -c 'uname -r && { cat /etc/os-release 2>/dev/null || cat /usr/lib/os-release; }'"
    ]


def test_server_with_another_host_key_is_not_logged_in_to(lab):
    """The session stops before authentication and reports HOST_KEY_MISMATCH."""
    other = _public(asyncssh.generate_private_key("ssh-ed25519"))
    unknown = lab.run(lambda server: _failure(replace(server, host_key=other)))
    assert unknown.reason is UnknownReason.HOST_KEY_MISMATCH
    assert unknown.subject == "web1"
    assert lab.attempts == [] and lab.commands == []


@pytest.mark.parametrize("algorithm", ["ecdsa-sha2-nistp256", "ssh-rsa"])
def test_host_key_of_another_type_is_a_mismatch(lab, algorithm):
    """A server that no longer has a key of the stored type is refused the same way (SRV-02)."""
    other = _public(asyncssh.generate_private_key(algorithm))
    unknown = lab.run(lambda server: _failure(replace(server, host_key=other)))
    assert unknown.reason is UnknownReason.HOST_KEY_MISMATCH
    assert lab.attempts == []


def test_a_key_the_account_knows_is_not_trusted(lab, monkeypatch, tmp_path):
    """Only the registered key counts, not ~/.ssh/known_hosts of the account that runs this."""
    for home in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(home, str(tmp_path))
    other = _public(asyncssh.generate_private_key("ssh-ed25519"))

    async def body(server):
        (tmp_path / ".ssh").mkdir()
        known = f"[{server.address}]:{server.port} {server.host_key}\n"
        (tmp_path / ".ssh/known_hosts").write_text(known)
        return await _failure(replace(server, host_key=other))

    assert lab.run(body).reason is UnknownReason.HOST_KEY_MISMATCH
    assert lab.attempts == []


def test_password_only_server_fails(lab):
    """No password is ever tried, and the reason is reported."""
    lab.password_only = True
    unknown = lab.run(_failure)
    assert unknown.reason is UnknownReason.CONNECTION_FAILED
    assert unknown.detail == "the server did not accept the registered key"
    assert [kind for kind, _ in lab.attempts] == ["begin"]


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="The stand-in ssh-agent needs a Unix socket, which asyncio cannot serve on Windows",
)
def test_only_the_registered_key_is_used(lab, tmp_path, monkeypatch):
    """ssh-agent and the default keys of the account are ignored."""
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    default, default_path = lab.new_key("home/.ssh/id_ed25519")
    (home / ".ssh" / "config").write_text(f"Host *\n  IdentityFile {default_path}\n  User root\n")
    monkeypatch.setenv("HOME", str(home))
    agent_used = []

    async def body(server):
        # An ssh-agent that records being asked. Only the account's own key is authorized.
        agent = await asyncio.start_unix_server(
            lambda reader, writer: agent_used.append(True) or writer.close(),
            str(tmp_path / "agent.sock"),
        )
        monkeypatch.setenv("SSH_AUTH_SOCK", str(tmp_path / "agent.sock"))
        try:
            return await _failure(server)
        finally:
            agent.close()

    registered = lab.authorized.pop()
    lab.authorized.append(default)
    unknown = lab.run(body)
    assert unknown.reason is UnknownReason.CONNECTION_FAILED
    assert agent_used == []
    offered = {value for kind, value in lab.attempts if kind == "publickey"}
    assert offered == {registered.get_fingerprint("sha256")}
    assert ("begin", "scan") in lab.attempts


def test_encrypted_or_missing_key_is_reported_without_connecting(lab, tmp_path):
    encrypted = tmp_path / "encrypted"
    key = asyncssh.generate_private_key("ssh-ed25519")
    key.write_private_key(encrypted, "pkcs8-pem", passphrase="x")
    for path in (encrypted, tmp_path / "missing"):
        unknown = lab.run(lambda server, path=path: _failure(replace(server, key_path=path)))
        assert unknown.reason is UnknownReason.CONNECTION_FAILED
        assert "registered key file" in unknown.detail
    assert lab.attempts == []


def _closed_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


async def _silent_server(body):
    """A server that accepts connections and never says anything."""
    # The writers are kept: a writer that is collected closes its connection.
    held = []
    server = await asyncio.start_server(lambda *stream: held.append(stream), "127.0.0.1", 0)
    try:
        return await body(server.sockets[0].getsockname()[1])
    finally:
        server.close()


@pytest.mark.parametrize("reason", ["connection failed", "timed out", "host key mismatch"])
def test_failure_is_reported_as_unknown(lab, monkeypatch, reason):
    """Each failure raises UnknownError with its own reason."""
    limit = REFUSAL_SECONDS if reason == "connection failed" else 0.5
    monkeypatch.setattr("agent.access.ssh_session.CONNECT_TIMEOUT_SECONDS", limit)
    other = _public(asyncssh.generate_private_key("ssh-ed25519"))
    lab.answers[str(SLEEP)] = None

    async def body(server):
        if reason == "connection failed":
            return await _failure(replace(server, port=_closed_port()))
        if reason == "timed out":
            return await _failure(server, SLEEP)
        return await _failure(replace(server, host_key=other))

    unknown = lab.run(body)
    assert unknown.reason == UnknownReason(reason)
    assert unknown.subject == "web1"
    # An Unknown never holds the address (SEC-04).
    assert "127.0.0.1" not in unknown.detail


def test_unresponsive_server_ends_within_the_time_limit(lab, monkeypatch):
    """A command that never finishes is stopped."""
    monkeypatch.setattr("agent.access.ssh_session.CONNECT_TIMEOUT_SECONDS", 0.5)
    lab.answers[str(SLEEP)] = None
    started = time.monotonic()
    unknown = lab.run(lambda server: _failure(server, SLEEP))
    assert unknown.reason is UnknownReason.TIMED_OUT
    assert unknown.detail == "the command did not finish within 0.5 seconds"

    async def silent(server):
        return await _silent_server(lambda port: _failure(replace(server, port=port)))

    unknown = lab.run(silent)
    assert unknown.reason is UnknownReason.TIMED_OUT
    assert unknown.detail == "no connection within 0.5 seconds"
    assert time.monotonic() - started < 5


def test_session_connects_once_and_only_when_a_command_runs(lab):
    async def body(server):
        async with SshSession(server) as session:
            await session.close()
            first = await session.run(ReadCommand(("true",), 5))
            second = await session.run(ReadCommand(("false",), 5))
        return first, second

    lab.answers.update({"true": (0, "yes\n"), "false": (1, "")})
    first, second = lab.run(body)
    assert (first.exit_code, first.stdout, second.exit_code) == (0, "yes\n", 1)
    assert [kind for kind, _ in lab.attempts].count("begin") == 1


def server_files(root):
    """Contents, modes, owners and change times of everything below root. Read times may change."""
    found = {}
    for path in [root, *sorted(root.rglob("*"))]:
        status = path.lstat()
        content = None
        if stat.S_ISREG(status.st_mode) and status.st_mode & stat.S_IRUSR:
            content = hashlib.sha256(path.read_bytes()).hexdigest()
        found[str(path.relative_to(root))] = (
            status.st_mode,
            status.st_uid,
            status.st_gid,
            status.st_size,
            status.st_mtime_ns,
            status.st_ctime_ns,
            content,
        )
    return found


def server_tree(root):
    """Files a scan of the OpenSSH test server reads: configuration, and installed libraries."""
    etc = root / "etc"
    (etc / "app.d").mkdir(parents=True)
    (etc / "app.conf").write_text("listen = 8080\npassword = hunter2\n")
    (etc / "app.conf").chmod(0o640)
    (etc / "app.d").chmod(0o750)
    (etc / "locked").write_text("hunter2\n")
    (etc / "locked").chmod(0o000)
    (etc / "current").symlink_to("app.conf")
    venv = root / "srv/app/.venv/lib/python3.12/site-packages/requests-2.30.0.dist-info"
    venv.mkdir(parents=True)
    (venv / "METADATA").write_text("Name: requests\nVersion: 2.30.0\n")
    lodash = root / "srv/web/node_modules/lodash"
    lodash.mkdir(parents=True)
    (lodash / "package.json").write_text('{"name": "lodash", "version": "4.17.20"}')
    gems = root / "srv/rails/vendor/bundle/ruby/3.2.0/specifications"
    gems.mkdir(parents=True)
    (gems / "nokogiri-1.15.5-x86_64-linux.gemspec").write_text("# stub\n")
    composer = root / "srv/shop/vendor/composer"
    composer.mkdir(parents=True)
    guzzle = '{"packages": [{"name": "guzzlehttp/guzzle", "version": "7.4.3"}]}'
    (composer / "installed.json").write_text(guzzle)
    api = root / "srv/api"
    api.mkdir(parents=True)
    newtonsoft = '{"libraries": {"Newtonsoft.Json/12.0.3": {"type": "package"}}}'
    (api / "Api.deps.json").write_text(newtonsoft)
    pom = "groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n"
    with zipfile.ZipFile(root / "srv/api/log4j-core-2.14.1.jar", "w") as jar:
        jar.writestr("META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties", pom)


def collector(root, port):
    """A collector whose catalog reads the tree's files, a service and the SSH port."""
    etc = root / "etc"
    facts = [
        FactSpec("app.exists", "file", str(etc / "app.conf"), FactType.BOOLEAN, key="exists"),
        FactSpec("app.mode", "file", str(etc / "app.conf"), FactType.NUMBER, key="mode"),
        FactSpec("app.owner", "file", str(etc / "app.conf"), FactType.TEXT, key="owner"),
        FactSpec(
            "app.d.type",
            "file",
            str(etc / "app.d"),
            FactType.CHOICE,
            key="type",
            choices=FILE_KINDS,
        ),
        FactSpec(
            "current.type",
            "file",
            str(etc / "current"),
            FactType.CHOICE,
            key="type",
            choices=FILE_KINDS,
        ),
        FactSpec("locked.mode", "file", str(etc / "locked"), FactType.NUMBER, key="mode"),
        FactSpec("gone.exists", "file", str(etc / "gone"), FactType.BOOLEAN, key="exists"),
        FactSpec("ssh.running", "service", "ssh", FactType.BOOLEAN, key="running"),
        FactSpec("ssh.product", "tcp", str(port), FactType.TEXT, key="product"),
    ]
    catalog = create_autospec(FactCatalog, instance=True)
    catalog.all.return_value = facts
    # No grant, so nothing is run as root; the server's sudo refuses anyway (SRV-03).
    grants = create_autospec(RootGrantStore, instance=True)
    grants.use.return_value = False
    grants.decision.return_value = None
    return Collector(catalog, grants)


def test_scan_leaves_the_server_unchanged(openssh, tmp_path):
    """File contents and modes on the test server are the same before and after."""
    root = tmp_path / "server"
    server_tree(root)
    server = openssh.server(library_roots=(str(root / "srv"),))
    scanner = collector(root, openssh.port)
    before = server_files(root)

    async def scan():
        snapshot = await scanner.collect(server)
        return snapshot, await scanner.changed_since(server, snapshot)

    snapshot, _ = asyncio.run(scan())

    assert server_files(root) == before
    # The scan did read the files.
    assert (snapshot.facts["app.mode"], snapshot.facts["locked.mode"]) == (0o640, 0)
    assert snapshot.facts["gone.exists"] is False
    found = {(p.ecosystem, p.name, p.version) for p in snapshot.inventory.packages}
    assert {
        ("PyPI", "requests", "2.30.0"),
        ("npm", "lodash", "4.17.20"),
        ("RubyGems", "nokogiri", "1.15.5"),
        ("Packagist", "guzzlehttp/guzzle", "7.4.3"),
        ("NuGet", "Newtonsoft.Json", "12.0.3"),
        ("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1"),
    } <= found


def test_restricted_key_still_collects(openssh, tmp_path):
    """With only the documented account and `restrict` key on the test server, collection works."""
    [line] = openssh.authorized_keys.read_text().splitlines()
    assert line.startswith("restrict ssh-ed25519 ")
    assert os.geteuid() != 0
    root = tmp_path / "server"
    server_tree(root)
    server = openssh.server(library_roots=(str(root / "srv"),))

    snapshot = asyncio.run(collector(root, openssh.port).collect(server))

    assert snapshot.system is not None and snapshot.state is not None
    assert snapshot.facts["app.exists"] is True
    assert snapshot.facts["app.owner"] == openssh.user
    assert (snapshot.facts["app.d.type"], snapshot.facts["current.type"]) == ("directory", "file")
    assert snapshot.facts["ssh.product"] == "OpenSSH"
    assert any(p.name == "requests" for p in snapshot.inventory.packages)


# What sshd may print for PermitRootLogin.
PERMIT_ROOT_LOGIN = ("yes", "prohibit-password", "without-password", "forced-commands-only", "no")

# The test server's systemd: vsftpd is installed and runs, snmpd is not installed.
SYSTEMCTL = """#!/bin/sh
# The service is the last argument, after --.
for service; do :; done
case "$1 $service" in
  "show vsftpd") echo LoadState=loaded ;;
  "show "*) echo LoadState=not-found ;;
  "is-active vsftpd") echo active ;;
  *) echo inactive; exit 3 ;;
esac
"""

# sudo with the agent's rule for sshd -T and no other. The user running the tests owns this
# server's host key, as root owns a real server's, so sshd -T reads this server's configuration.
SUDO_WITH_RULE = """#!/bin/sh
printf '%s\\n' "$*" >> "$(dirname "$0")/sudo-calls"
[ "$1" = -n ] || exit 1
shift
if [ "$1" = -l ]; then
  shift
  [ "$*" = "/usr/sbin/sshd -T" ] && echo "$*" && exit 0
elif [ "$*" = "/usr/sbin/sshd -T" ]; then
  exec @SSHD@ -T -f @CONFIG@
fi
echo "sudo: a password is required" >&2
exit 1
"""


def _user_namespaces_allowed():
    limits = ("user/max_user_namespaces", "kernel/unprivileged_userns_clone")
    paths = [Path("/proc/sys") / limit for limit in limits]
    return Path("/proc/self/ns/user").exists() and all(
        int(path.read_text()) for path in paths if path.exists()
    )


def test_files_settings_and_services_are_read_on_the_test_server(openssh, tmp_path):
    """CHK-01: over SSH, file attributes, sshd's settings and whether services run.

    sshd -T and the commands around it are real. sudo and systemctl stand in for what the test
    server, run without root, cannot have: the agent's sudo rule and a running systemd.
    """
    root = tmp_path / "server"
    server_tree(root)
    etc = root / "etc"
    openssh.settings(
        "PermitRootLogin no\nMaxAuthTries 3\nX11Forwarding yes\nLoginGraceTime 2m\n"
        "Ciphers aes256-ctr,aes128-ctr\n"
    )
    sudo = SUDO_WITH_RULE.replace("@SSHD@", openssh.sshd)
    sudo = sudo.replace("@CONFIG@", str(openssh.folder / "settings_config"))
    for name, script in (("sudo", sudo), ("systemctl", SYSTEMCTL)):
        (openssh.bin / name).write_text(script)
        (openssh.bin / name).chmod(0o755)
    sshd = [
        ("sshd.permit_root_login", FactType.CHOICE, "permitrootlogin"),
        ("sshd.max_auth_tries", FactType.NUMBER, "maxauthtries"),
        ("sshd.x11_forwarding", FactType.BOOLEAN, "x11forwarding"),
        ("sshd.password_authentication", FactType.BOOLEAN, "passwordauthentication"),
        ("sshd.login_grace_time", FactType.NUMBER, "logingracetime"),
    ]
    ciphers = FactSpec(
        "sshd.ciphers", "sshd", "", FactType.TEXT, "ciphers", many=True, reason="r", root=True
    )
    sack = FactSpec("tcp_sack", "kernel", "net.ipv4.tcp_sack", FactType.NUMBER, "setting")
    userns = FactSpec("userns", "kernel", "", FactType.BOOLEAN, "unprivileged_userns")
    facts = [
        FactSpec("app.mode", "file", str(etc / "app.conf"), FactType.NUMBER, key="mode"),
        FactSpec("app.owner", "file", str(etc / "app.conf"), FactType.TEXT, key="owner"),
        FactSpec("app.d.mode", "file", str(etc / "app.d"), FactType.NUMBER, key="mode"),
        FactSpec("current.mode", "file", str(etc / "current"), FactType.NUMBER, key="mode"),
        FactSpec("gone.exists", "file", str(etc / "gone"), FactType.BOOLEAN, key="exists"),
        FactSpec("vsftpd.exists", "service", "vsftpd", FactType.BOOLEAN, key="exists"),
        FactSpec("vsftpd.running", "service", "vsftpd", FactType.BOOLEAN, key="running"),
        FactSpec("snmpd.exists", "service", "snmpd", FactType.BOOLEAN, key="exists"),
        *(
            FactSpec(name, "sshd", "", kind, key=key, choices=PERMIT_ROOT_LOGIN, root=True)
            if kind is FactType.CHOICE
            else FactSpec(name, "sshd", "", kind, key=key, root=True)
            for name, kind, key in sshd
        ),
        ciphers,
        sack,
        userns,
    ]
    catalog = create_autospec(FactCatalog, instance=True)
    catalog.all.return_value = facts
    grants = create_autospec(RootGrantStore, instance=True)
    # The administrator allowed sshd's settings, and nothing else.
    grants.use.side_effect = lambda request, scheduled: request == SshdSettings.request("web1")
    grants.decision.return_value = None
    server = openssh.server(library_roots=(str(root / "srv"),))

    snapshot = asyncio.run(Collector(catalog, grants).collect(server))

    assert {name: snapshot.facts.get(name) for name in (spec.name for spec in facts)} == {
        "app.mode": 0o640,
        "app.owner": openssh.user,
        "app.d.mode": 0o750,
        # A link is read as the file it points to.
        "current.mode": 0o640,
        "gone.exists": False,
        "vsftpd.exists": True,
        "vsftpd.running": True,
        "snmpd.exists": False,
        "sshd.permit_root_login": "no",
        "sshd.max_auth_tries": 3,
        "sshd.x11_forwarding": True,
        "sshd.password_authentication": False,
        # sshd gives the time in seconds, whatever unit the settings have.
        "sshd.login_grace_time": 120,
        "sshd.ciphers": ("aes256-ctr", "aes128-ctr"),
        # This computer's kernel, as the test server is on it.
        "tcp_sack": int(Path("/proc/sys/net/ipv4/tcp_sack").read_text()),
        "userns": _user_namespaces_allowed(),
    }
    calls = (openssh.bin / "sudo-calls").read_text().splitlines()
    assert set(calls) == {"-n -l /usr/sbin/sshd -T", "-n /usr/sbin/sshd -T"}
    # sudo is asked about the rule once a session.
    assert calls.count("-n -l /usr/sbin/sshd -T") == 1


# testparm as Samba 4.24 prints for a share with the default way to keep Mac metadata. It ends
# with 1 for a mere warning.
TESTPARM = """#!/bin/sh
echo "Loaded services file OK." >&2
printf '[global]\\n\\tldap admin dn = %s\\n\\tnt pipe support = No\\n' hunter2-samba
printf '\\tserver schannel = Yes\\n\\tvfs objects = \\n\\n[media]\\n\\tvfs objects = catia fruit\\n'
exit 1
"""
# named-checkconf as BIND 9.20 prints with -px, which hides the secrets of keys.
CHECKCONF = """#!/bin/sh
printf 'options {\\n\\trecursion yes;\\n};\\nkey "hunter2-bind" {\\n\\tsecret "????";\\n};\\n'
"""


def test_settings_of_programs_are_read_on_the_test_server(openssh, tmp_path, monkeypatch):
    """CHK-01, CHK-06: over SSH and without root, what Samba, nginx, BIND and Tomcat use. A
    password in their settings is not in the snapshot, and nothing on the server changes.

    The files and the commands are real; testparm and named-checkconf are stand-ins.
    """
    root = tmp_path / "server"
    server_tree(root)
    nginx = root / "etc/nginx"
    (nginx / "conf.d").mkdir(parents=True)
    (nginx / "nginx.conf").write_text("events {}\nhttp { include conf.d/*.conf; }\n")
    (nginx / "conf.d/shop.conf").write_text(
        "server { listen 443 ssl http2; http2_max_concurrent_streams 256;\n"
        ' proxy_set_header Authorization "Basic hunter2-nginx"; location /v { mp4; } }\n'
    )
    (nginx / "site.key").write_text("hunter2-key")
    (root / "etc/samba").mkdir()
    (root / "etc/samba/smb.conf").write_text("[global]\n  ldap admin dn = hunter2-samba\n")
    (openssh.bin / "testparm").write_text(TESTPARM)
    (openssh.bin / "testparm").chmod(0o755)
    (root / "etc/bind").mkdir()
    (root / "etc/bind/named.conf").write_text('key "hunter2-bind" { secret "aHVudGVyMg=="; };\n')
    (openssh.bin / "named-checkconf").write_text(CHECKCONF)
    (openssh.bin / "named-checkconf").chmod(0o755)
    monkeypatch.setattr(commands, "BIND_CONFS", (str(root / "etc/bind/named.conf"),))
    tomcat = root / "etc/tomcat"
    tomcat.mkdir()
    (tomcat / "server.xml").write_text(
        '<Server shutdown="hunter2-tomcat"><Service><Connector protocol="AJP/1.3" port="8009"/>'
        '<Engine name="Catalina"><Host name="localhost"/></Engine></Service></Server>\n'
    )
    (tomcat / "web.xml").write_text("<web-app/>")
    (root / "var/lib/tomcat/webapps/shop/WEB-INF").mkdir(parents=True)
    (root / "var/lib/tomcat/webapps/shop/WEB-INF/web.xml").write_text(
        "<web-app><context-param><param-value>hunter2-app</param-value></context-param></web-app>"
    )
    monkeypatch.setattr(commands, "TOMCAT_CONFS", f"{root}{commands.TOMCAT_CONFS}")
    monkeypatch.setattr(commands, "TOMCAT_APPS", (f"{root}{commands.TOMCAT_APPS[0]}",))
    monkeypatch.setattr(commands, "TOMCAT_OTHERS", f"{root}{commands.TOMCAT_OTHERS}")
    monkeypatch.setattr(commands, "SAMBA_CONF", str(root / "etc/samba/smb.conf"))
    monkeypatch.setattr(commands, "NGINX_CONF", str(nginx / "nginx.conf"))
    monkeypatch.setattr(commands, "NGINX_PLACES", (str(nginx),))
    catalog = create_autospec(FactCatalog, instance=True)
    catalog.all.return_value = [
        FactSpec(
            "samba.server_schannel",
            "samba",
            "",
            FactType.CHOICE,
            "server_schannel",
            choices=("yes", "no", "auto"),
        ),
        *(
            FactSpec(f"{probe}.{key}", probe, "", kind, key)
            for probe, key, kind in (
                ("samba", "nt_pipe_support", FactType.BOOLEAN),
                ("samba", "fruit_default_options", FactType.BOOLEAN),
                ("nginx", "mp4", FactType.BOOLEAN),
                ("nginx", "http2", FactType.BOOLEAN),
                ("nginx", "http2_max_concurrent_streams", FactType.NUMBER),
                ("nginx", "php_unchecked_path_info", FactType.BOOLEAN),
                ("bind", "dnssec_validation", FactType.BOOLEAN),
                ("tomcat", "ajp_without_secret", FactType.BOOLEAN),
                ("tomcat", "partial_put_writes", FactType.BOOLEAN),
            )
        ),
    ]
    grants = create_autospec(RootGrantStore, instance=True)
    before = server_files(root)

    server = openssh.server(library_roots=(str(root / "srv"),))
    snapshot = asyncio.run(Collector(catalog, grants).collect(server))

    assert snapshot.facts == {
        "samba.server_schannel": "yes",
        "samba.nt_pipe_support": False,
        "samba.fruit_default_options": True,
        "nginx.mp4": True,
        "nginx.http2": True,
        "nginx.http2_max_concurrent_streams": 256,
        "nginx.php_unchecked_path_info": False,
        "bind.dnssec_validation": True,
        "tomcat.ajp_without_secret": True,
        "tomcat.partial_put_writes": False,
    }
    assert "hunter2" not in repr(snapshot)
    assert server_files(root) == before
    grants.use.assert_not_called()


async def _refused(openssh, key):
    """What the server refuses a key: a terminal, local forwarding, remote forwarding."""
    host = asyncssh.import_public_key(openssh.host_key)
    refused = []
    async with asyncssh.connect(
        "127.0.0.1",
        openssh.port,
        username=openssh.user,
        client_keys=[key],
        known_hosts=([host], [], []),
        agent_path=None,
    ) as connection:
        assert (await connection.run("echo ran", check=True)).stdout == "ran\n"
        try:
            process = await connection.create_process("tty", request_pty="force", term_type="xterm")
            await process.wait()
        except asyncssh.ChannelOpenError:
            refused.append("pty")
        try:
            _, writer = await connection.open_connection("127.0.0.1", openssh.port)
            writer.close()
        except asyncssh.ChannelOpenError:
            refused.append("local forwarding")
        try:
            listener = await connection.forward_remote_port("127.0.0.1", 0, "127.0.0.1", 9)
            listener.close()
        except asyncssh.ChannelListenError:
            refused.append("remote forwarding")
    return refused


def test_restricted_key_cannot_forward_or_get_a_terminal(openssh):
    """Port forwarding and pty allocation are refused by the test server."""
    agent_key = asyncssh.read_private_key(openssh.key_path)
    assert asyncio.run(_refused(openssh, agent_key)) == [
        "pty",
        "local forwarding",
        "remote forwarding",
    ]
    # The same server lets a key without `restrict` do all three: the option is what refuses them.
    other = asyncssh.generate_private_key("ssh-ed25519")
    with openssh.authorized_keys.open("a") as keys:
        keys.write(other.export_public_key("openssh").decode())
    assert asyncio.run(_refused(openssh, other)) == []
