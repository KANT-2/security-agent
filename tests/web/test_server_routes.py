import stat
import sys
from dataclasses import replace

import asyncssh
import psycopg
import pytest
from fastapi.testclient import TestClient

from agent.access import SUDO_FILE, ContainerLists, RootRequest, render_sudo_rules
from agent.application import Application
from agent.packages import library_names_request
from agent.probes import FactSpec, FactType
from agent.web import create_app

GUARD = {"X-Vuln-Agent": "1"}
OTHER_FINGERPRINT = "SHA256:" + "A" * 43


@pytest.fixture
def application(tmp_path, database, empty_database):
    return Application(tmp_path, database)


@pytest.fixture
def client(application):
    return TestClient(
        create_app(application, hosts=["testserver"], production=False), headers=GUARD
    )


def _form(server, **changes):
    form = {
        "name": server.name,
        "address": server.address,
        "port": server.port,
        "user": server.user,
    }
    return {**form, **changes}


def _keys(tmp_path):
    """The files in the folder of keys the agent made."""
    folder = tmp_path / "keys"
    return sorted(p.name for p in folder.iterdir()) if folder.exists() else []


def _authorize(lab, line):
    """Put the public line in the scan account's authorized_keys, as the administrator does."""
    assert line.startswith("restrict ")
    lab.authorized.append(asyncssh.import_public_key(line.removeprefix("restrict ")))


def _events(postgres):
    with psycopg.connect(postgres.owner_url) as owner:
        return owner.execute(
            "SELECT server, action, actor_id FROM server_events ORDER BY id"
        ).fetchall()


def test_server_is_listed_and_tested_after_its_host_key_is_compared(
    client, application, lab, postgres, tmp_path
):
    """SRV-01, SRV-02: nothing is saved, and no key made, until the fingerprint is compared."""
    with lab.serving() as server:
        shown = client.post("/api/servers/host-key", json=_form(server))
        assert shown.json() == {
            "algorithm": "ssh-ed25519",
            "fingerprint": lab.host_key.get_fingerprint("sha256"),
            "server_file": "/etc/ssh/ssh_host_ed25519_key.pub",
        }
        assert client.get("/api/servers").json() == []
        assert lab.attempts == []
        assert _keys(tmp_path) == []

        body = {**_form(server), "fingerprint": shown.json()["fingerprint"]}
        saved = client.post("/api/servers", json=body)
        assert saved.status_code == 201
        line = saved.json()["authorized_key"]
        listed = {
            "name": "web1",
            "user": "scan",
            "address": "127.0.0.1",
            "port": server.port,
            "authorized_key": line,
            "sshd_logins": None,
            "sshd_settings": None,
            "containers": None,
            "libraries": None,
        }
        assert saved.json() == listed
        assert client.get("/api/servers").json() == [listed]
        # Saving tries no login: the key is not authorized on the server yet (#115).
        assert lab.attempts == []

        refused = client.post("/api/servers/web1/test")
        _authorize(lab, line)
        tested = client.post("/api/servers/web1/test")
    assert (refused.json()["connected"], refused.json()["reason"]) == (False, "connection failed")
    assert tested.json() == {
        "server": "web1",
        "connected": True,
        "system": "Debian GNU/Linux 12 (bookworm)",
        "kernel": "6.1.0-21-amd64",
        "reason": None,
        "detail": None,
    }
    stored = application.servers.get("web1")
    assert stored.host_key == lab.public_key
    assert application.keys.owns(stored.key_path)
    # Until sign-in is decided, who registered cannot be told (WEB-01).
    assert _events(postgres) == [("web1", "register", None)]


def test_server_is_not_registered_unless_it_presents_the_compared_key(client, application, lab):
    """SRV-02: a fingerprint the administrator did not compare saves nothing."""
    with lab.serving() as server:
        response = client.post(
            "/api/servers", json={**_form(server), "fingerprint": OTHER_FINGERPRINT}
        )
        missing = client.post("/api/servers", json=_form(server))
    assert response.status_code == 400
    assert "other than the one you compared" in response.json()["detail"]
    assert missing.status_code == 422
    assert application.servers.all() == []
    assert lab.attempts == []


@pytest.mark.skipif(sys.platform == "win32", reason="No POSIX permissions on Windows")
def test_private_key_stays_on_this_computer(client, application, lab, tmp_path):
    """#115, SRV-01, WEB-01: the agent makes the key, and the browser gets only its public line."""
    with lab.serving() as server:
        fingerprint = lab.host_key.get_fingerprint("sha256")
        saved = client.post("/api/servers", json={**_form(server), "fingerprint": fingerprint})
        listed = client.get("/api/servers")
    key_path = application.servers.get("web1").key_path
    assert key_path.parent == (tmp_path / "keys").resolve()
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(key_path.parent.stat().st_mode) == 0o700
    key = asyncssh.read_private_key(key_path)
    assert key.algorithm == b"ssh-ed25519"
    public = key.export_public_key("openssh").decode().strip()
    assert saved.json()["authorized_key"] == f"restrict {public}"
    browser = saved.text + listed.text
    for text in [*key_path.read_text().splitlines(), key_path.name, str(tmp_path)]:
        assert text not in browser


def test_refused_registration_leaves_no_key(client, application, lab, tmp_path):
    """#115: a key is made only for a server that is saved."""
    with lab.serving() as server:
        application.register(server)
        fingerprint = lab.host_key.get_fingerprint("sha256")
        taken = client.post("/api/servers", json={**_form(server), "fingerprint": fingerprint})
        other = client.post(
            "/api/servers", json={**_form(server, name="web2"), "fingerprint": OTHER_FINGERPRINT}
        )
    assert taken.status_code == 400 and "already registered" in taken.json()["detail"]
    assert other.status_code == 400
    assert _keys(tmp_path) == []
    assert [s.name for s in application.servers.all()] == ["web1"]


@pytest.mark.parametrize(
    ("changes", "detail"),
    [
        ({"name": "web 1"}, "A server name is"),
        ({"name": "-web1"}, "A server name is"),
        ({"address": "[::1]"}, "Give a host name or an IP address"),
        ({"address": "10.0.0.1:22"}, "Give a host name or an IP address"),
        ({"port": 0}, "A port is 1 to 65535"),
        ({"port": 70000}, "A port is 1 to 65535"),
        ({"user": "scan; id"}, "Give the name of the scan account"),
    ],
)
def test_form_is_checked_before_connecting(client, lab, changes, detail):
    with lab.serving() as server:
        response = client.post("/api/servers/host-key", json=_form(server, **changes))
    assert response.status_code == 400
    assert detail in response.json()["detail"]
    assert lab.connections == 0


def test_name_of_a_registered_address_is_refused(client, application, lab, tmp_path):
    """SRV-01: a name is never the address of a server, so the model never sees one."""
    with lab.serving() as server:
        application.register(replace(server, name="db1", address="web1"))
        fingerprint = lab.host_key.get_fingerprint("sha256")
        response = client.post("/api/servers", json={**_form(server), "fingerprint": fingerprint})
    assert response.status_code == 400
    assert [s.name for s in application.servers.all()] == ["db1"]
    assert _keys(tmp_path) == []


def test_unreachable_server_is_reported(client, lab, monkeypatch):
    with lab.serving() as server:
        response = client.post("/api/servers/host-key", json=_form(server, port=1))
    assert response.status_code == 502
    assert response.json() == {
        "detail": "Could not check the host key: connection failed"
        " (the server refused the connection)",
        "reason": "connection failed",
    }


def test_failed_connection_test_says_why(client, application, lab):
    """CHK-04: the test answers with the reason, and never with the address (SEC-04)."""
    other = asyncssh.generate_private_key("ssh-ed25519").export_public_key("openssh").decode()
    with lab.serving() as server:
        application.register(replace(server, host_key=other.strip()))
        tested = client.post("/api/servers/web1/test")
    assert tested.status_code == 200
    assert tested.json() == {
        "server": "web1",
        "connected": False,
        "system": None,
        "kernel": None,
        "reason": "host key mismatch",
        "detail": "the server presented a host key other than the registered one",
    }
    assert lab.attempts == []


def test_only_a_registered_server_is_tested(client, lab):
    """SEC-02: a name that is not registered, or an address, is refused without connecting."""
    with lab.serving():
        for name in ("db1", "127.0.0.1"):
            response = client.post(f"/api/servers/{name}/test")
            assert response.json() == {
                "detail": "No server is registered under that name",
                "code": "server_missing",
            }
    assert lab.connections == 0


def test_removed_server_is_gone_with_its_own_activations(client, application, lab, postgres):
    """SEC-02: a removed server cannot be scanned at once."""
    with lab.serving() as server:
        application.register(server)
    forgotten = []
    application.checks.forget_server = lambda name, actor: forgotten.append((name, actor))
    assert client.delete("/api/servers/web1").status_code == 204
    assert application.servers.all() == []
    assert forgotten == [("web1", None)]
    assert _events(postgres)[-1] == ("web1", "remove", None)
    assert client.delete("/api/servers/web1").status_code == 400


def test_key_that_cannot_be_made_says_why_and_saves_nothing(client, application, lab, tmp_path):
    """The reason is given, and no path: where keys are kept is not the browser's (WEB-01)."""
    (tmp_path / "keys").write_text("a file where the folder should be")
    with lab.serving() as server:
        fingerprint = lab.host_key.get_fingerprint("sha256")
        response = client.post("/api/servers", json={**_form(server), "fingerprint": fingerprint})
    assert response.status_code == 400
    # The reason is the system's own words, which Windows gives in its language.
    detail = response.json()["detail"]
    assert detail.startswith("Could not make a key for web1: ")
    assert len(detail) > len("Could not make a key for web1: ")
    assert str(tmp_path) not in detail
    assert application.servers.all() == []


def test_removing_a_server_deletes_only_the_key_the_agent_made(client, application, lab, tmp_path):
    """#115: a key given by path on the command line stays."""
    with lab.serving() as server:
        application.register(server)
        fingerprint = lab.host_key.get_fingerprint("sha256")
        made = client.post(
            "/api/servers",
            json={**_form(server, name="web2"), "fingerprint": fingerprint},
        )
    assert made.status_code == 201 and len(_keys(tmp_path)) == 2
    assert client.get("/api/servers").json()[0]["authorized_key"] is None
    assert client.delete("/api/servers/web2").status_code == 204
    assert _keys(tmp_path) == []
    assert client.delete("/api/servers/web1").status_code == 204
    assert lab.key_path.exists()


def test_changes_to_servers_need_the_header(application, lab):
    """CSRF: another site cannot register or remove a server."""
    client = TestClient(create_app(application, hosts=["testserver"], production=False))
    with lab.serving() as server:
        assert client.post("/api/servers/host-key", json=_form(server)).status_code == 403
        assert client.post("/api/servers/web1/test").status_code == 403
        assert client.delete("/api/servers/web1").status_code == 403
    assert lab.connections == 0


def test_key_that_cannot_be_deleted_is_reported_after_removing(client, application, lab):
    """The server is gone either way, and the message says the key was left (#115)."""
    with lab.serving() as server:
        fingerprint = lab.host_key.get_fingerprint("sha256")
        client.post("/api/servers", json={**_form(server), "fingerprint": fingerprint})

    def refuse(key_path):
        raise PermissionError(13, "Permission denied")

    application.keys.remove = refuse
    response = client.delete("/api/servers/web1")
    assert response.status_code == 400
    assert response.json() == {
        "detail": "Removed web1, but could not delete the key made for it: Permission denied",
        "code": "key_left",
    }
    assert application.servers.all() == []


def test_the_sudo_rules_are_shown_and_sshd_records_allowed_for_a_registered_server(
    client, application, lab
):
    """SRV-05: the rules are shown for the administrator to put on the server; nothing is
    installed. They name the catalog's files.

    Scheduled scans read sshd's records only with a permanent decision (CHK-06).
    """
    with lab.serving() as server:
        client.post("/api/servers", json={**_form(server), "fingerprint": _fingerprint(lab)})
    application.facts.add(FactSpec("root.ssh.mode", "file", "/root/.ssh", FactType.NUMBER, "mode"))
    shown = client.get("/api/servers/web1/sudo-rules").json()
    assert (shown["server"], shown["file"]) == ("web1", SUDO_FILE)
    files = [s.subject for s in application.facts.all() if s.probe == "file"]
    assert files
    assert shown["rules"] == render_sudo_rules(application.servers.get("web1"), files)
    assert "scan ALL=(root) NOPASSWD: /usr/sbin/sshd -T\n" in shown["rules"]
    for path in files:
        assert f" -- {path}\n" in shown["rules"]
    assert "127.0.0.1" not in shown["rules"]
    assert lab.attempts == []

    once = client.post("/api/servers/web1/sshd-logins", json={"decision": "once"})
    assert once.status_code == 400
    assert client.get("/api/servers").json()[0]["sshd_logins"] is None

    saved = client.post("/api/servers/web1/sshd-logins", json={"decision": "always"})
    assert saved.json() == {
        "server": "web1",
        "fact": "sshd logins",
        "path": "sshd authentication log",
        "decision": "always",
    }
    assert client.get("/api/servers").json()[0]["sshd_logins"] == "always"
    request = RootRequest("web1", "sshd logins", "sshd authentication log")
    assert application.grants.use(request, scheduled=True)
    client.post("/api/servers/web1/sshd-logins", json={"decision": "deny"})
    assert client.get("/api/servers").json()[0]["sshd_logins"] == "deny"


def test_sshd_settings_are_allowed_for_every_scan_with_one_decision(client, application, lab):
    """CHK-01, SRV-05: one decision lets scans, scheduled ones too, read every sshd setting."""
    with lab.serving() as server:
        client.post("/api/servers", json={**_form(server), "fingerprint": _fingerprint(lab)})
    once = client.post("/api/servers/web1/sshd-settings", json={"decision": "once"})
    assert once.status_code == 400
    assert client.get("/api/servers").json()[0]["sshd_settings"] is None

    saved = client.post("/api/servers/web1/sshd-settings", json={"decision": "always"})
    assert saved.json() == {
        "server": "web1",
        "fact": "sshd settings",
        "path": "sshd -T",
        "decision": "always",
    }
    listed = client.get("/api/servers").json()[0]
    assert (listed["sshd_settings"], listed["sshd_logins"]) == ("always", None)
    request = RootRequest("web1", "sshd settings", "sshd -T")
    assert application.grants.use(request, scheduled=True)
    assert application.grants.use(request, scheduled=False)
    client.post("/api/servers/web1/sshd-settings", json={"decision": "deny"})
    assert client.get("/api/servers").json()[0]["sshd_settings"] == "deny"


def test_containers_are_allowed_for_every_scan_with_one_decision(client, application, lab):
    """CHK-07, SRV-05: one decision lets scans, scheduled ones too, read every container."""
    with lab.serving() as server:
        client.post("/api/servers", json={**_form(server), "fingerprint": _fingerprint(lab)})
    once = client.post("/api/servers/web1/containers", json={"decision": "once"})
    assert once.status_code == 400
    saved = client.post("/api/servers/web1/containers", json={"decision": "always"})
    assert saved.json()["fact"] == "containers"
    listed = client.get("/api/servers").json()[0]
    assert (listed["containers"], listed["sshd_settings"]) == ("always", None)
    assert application.grants.use(ContainerLists.request("web1"), scheduled=True)
    client.post("/api/servers/web1/containers", json={"decision": "deny"})
    assert client.get("/api/servers").json()[0]["containers"] == "deny"


def test_library_names_are_allowed_for_every_scan_with_one_decision(client, application, lab):
    """SRV-05, #5: one decision for every search place, apart from the others."""
    with lab.serving() as server:
        client.post("/api/servers", json={**_form(server), "fingerprint": _fingerprint(lab)})
    once = client.post("/api/servers/web1/libraries", json={"decision": "once"})
    assert once.status_code == 400
    client.post("/api/servers/web1/libraries", json={"decision": "always"})
    listed = client.get("/api/servers").json()[0]
    assert (listed["libraries"], listed["containers"]) == ("always", None)
    assert application.grants.use(library_names_request("web1"), scheduled=True)


@pytest.mark.parametrize(
    "path", ["sudo-rules", "sshd-logins", "sshd-settings", "containers", "libraries"]
)
def test_reading_as_root_names_only_a_registered_server(client, path):
    if path == "sudo-rules":
        response = client.get(f"/api/servers/10.0.0.9/{path}")
    else:
        response = client.post(f"/api/servers/10.0.0.9/{path}", json={"decision": "always"})
    assert response.json() == {
        "detail": "No server is registered under that name",
        "code": "server_missing",
    }


def test_sshd_records_are_allowed_only_with_the_header(application, lab, client):
    with lab.serving() as server:
        client.post("/api/servers", json={**_form(server), "fingerprint": _fingerprint(lab)})
    bare = TestClient(create_app(application, hosts=["testserver"], production=False))
    for path in ("sshd-logins", "sshd-settings", "containers", "libraries"):
        response = bare.post(f"/api/servers/web1/{path}", json={"decision": "always"})
        assert response.status_code == 403
    listed = client.get("/api/servers").json()[0]
    assert (listed["sshd_logins"], listed["sshd_settings"]) == (None, None)


def _fingerprint(lab):
    return lab.host_key.get_fingerprint("sha256")
