import sys
from dataclasses import replace

import asyncssh
import psycopg
import pytest
from fastapi.testclient import TestClient

from agent.application import Application
from agent.web import create_app

GUARD = {"X-Vuln-Agent": "1"}
OTHER_FINGERPRINT = "SHA256:" + "A" * 43


@pytest.fixture
def application(tmp_path, database, empty_database):
    return Application(tmp_path, database)


@pytest.fixture
def client(application):
    return TestClient(create_app(application, hosts=["testserver"]), headers=GUARD)


def _form(server, **changes):
    form = {
        "name": server.name,
        "address": server.address,
        "port": server.port,
        "user": server.user,
        "key_path": str(server.key_path),
    }
    return {**form, **changes}


def _events(postgres):
    with psycopg.connect(postgres.owner_url) as owner:
        return owner.execute(
            "SELECT server, action, actor_id FROM server_events ORDER BY id"
        ).fetchall()


def test_server_is_listed_and_tested_after_its_host_key_is_compared(
    client, application, lab, postgres
):
    """SRV-01, SRV-02: nothing is saved until the administrator compared the fingerprint."""
    with lab.serving() as server:
        shown = client.post("/api/servers/host-key", json=_form(server))
        assert shown.json() == {
            "algorithm": "ssh-ed25519",
            "fingerprint": lab.host_key.get_fingerprint("sha256"),
            "server_file": "/etc/ssh/ssh_host_ed25519_key.pub",
        }
        assert client.get("/api/servers").json() == []
        assert lab.attempts == []

        body = {**_form(server), "fingerprint": shown.json()["fingerprint"]}
        saved = client.post("/api/servers", json=body)
        assert saved.status_code == 201
        listed = {"name": "web1", "user": "scan", "address": "127.0.0.1", "port": server.port}
        assert saved.json() == listed
        assert client.get("/api/servers").json() == [listed]

        tested = client.post("/api/servers/web1/test")
    assert tested.json() == {
        "server": "web1",
        "connected": True,
        "system": "Debian GNU/Linux 12 (bookworm)",
        "kernel": "6.1.0-21-amd64",
        "reason": None,
        "detail": None,
    }
    stored = application.servers.get("web1")
    assert (stored.host_key, stored.key_path) == (lab.public_key, lab.key_path.resolve())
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
@pytest.mark.parametrize("mode", [0o640, 0o644])
def test_key_others_can_read_is_refused_before_connecting(client, application, lab, mode):
    """SRV-01: the key is checked before the host key is read."""
    lab.key_path.chmod(mode)
    with lab.serving() as server:
        response = client.post("/api/servers/host-key", json=_form(server))
        saved = client.post(
            "/api/servers",
            json={**_form(server), "fingerprint": lab.host_key.get_fingerprint("sha256")},
        )
    assert response.status_code == 400 and "chmod 600" in response.json()["detail"]
    assert saved.status_code == 400 and "chmod 600" in saved.json()["detail"]
    assert application.servers.all() == []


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
        ({"key_path": "scan"}, "Give the absolute path"),
    ],
)
def test_form_is_checked_before_connecting(client, lab, changes, detail):
    with lab.serving() as server:
        response = client.post("/api/servers/host-key", json=_form(server, **changes))
    assert response.status_code == 400
    assert detail in response.json()["detail"]
    assert lab.connections == 0


def test_name_of_a_registered_address_is_refused(client, application, lab):
    """SRV-01: a name is never the address of a server, so the model never sees one."""
    with lab.serving() as server:
        application.register(replace(server, name="db1", address="web1"))
        fingerprint = lab.host_key.get_fingerprint("sha256")
        response = client.post("/api/servers", json={**_form(server), "fingerprint": fingerprint})
    assert response.status_code == 400
    assert [s.name for s in application.servers.all()] == ["db1"]


def test_unreachable_server_is_reported(client, lab, monkeypatch):
    with lab.serving() as server:
        response = client.post("/api/servers/host-key", json=_form(server, port=1))
    assert response.status_code == 502
    assert response.json() == {
        "detail": "Could not check the host key: connection failed"
        " (the server refused the connection)"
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
            assert response.json() == {"detail": "No server is registered under that name"}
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


def test_changes_to_servers_need_the_header(application, lab):
    """CSRF: another site cannot register or remove a server."""
    client = TestClient(create_app(application, hosts=["testserver"]))
    with lab.serving() as server:
        assert client.post("/api/servers/host-key", json=_form(server)).status_code == 403
        assert client.post("/api/servers/web1/test").status_code == 403
        assert client.delete("/api/servers/web1").status_code == 403
    assert lab.connections == 0
