"""CHK-02: HTTP read from outside the server, here on this computer: never a real server."""

import asyncio
import datetime
import ipaddress
import socket
import ssl
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import create_autospec

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from agent.access import RootReader, SshSession, Target
from agent.probes import FactSpec, FactType
from agent.probes.http_probe import HttpProbe
from agent.results import UnknownError, UnknownReason
from agent.servers import Server

SERVER = Server("web1", "127.0.0.1", "scan", "/keys/scan", "ssh-ed25519 AAAA")


@contextmanager
def serving(status=200, headers=(), tls=None):
    """An HTTP server on this computer that answers every GET alike, and records each request."""
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.path, self.headers.get("Host")))
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header("Content-Length", "15")
            self.end_headers()
            self.wfile.write(b"secret: hunter2")

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    if tls:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1], seen
    finally:
        server.shutdown()
        server.server_close()


def read(subject, key, kind=FactType.NUMBER):
    spec = FactSpec(f"h.{key}", "http", subject, kind, key=key, reason="r")
    session = create_autospec(SshSession, instance=True)
    target = Target(SERVER, session, create_autospec(RootReader, instance=True))
    return asyncio.run(HttpProbe().read(target, spec))


def test_status_and_headers_are_read_and_the_body_is_not_kept():
    headers = [("X-Powered-By", "PHP/8.2.7"), ("Strict-Transport-Security", "max-age=63072000")]
    with serving(headers=headers) as (port, seen):
        assert read(f"http:{port}/status", "status") == 200
        assert read(f"http:{port}/status", "x-powered-by", FactType.VERSION) == "PHP/8.2.7"
        assert read(f"http:{port}/", "strict-transport-security", FactType.BOOLEAN) is True
        assert read(f"http:{port}/", "x-frame-options", FactType.BOOLEAN) is False
        with pytest.raises(UnknownError) as raised:
            read(f"http:{port}/", "x-frame-options", FactType.TEXT)
    assert raised.value.unknown.detail == "the response has no such header"
    # Only the registered address was asked.
    assert {host for _, host in seen} == {f"127.0.0.1:{port}"}
    assert [path for path, _ in seen][:2] == ["/status", "/status"]


def test_redirects_are_not_followed():
    """No request reaches the address in the Location header."""
    with (
        serving() as (elsewhere, reached),
        serving(302, [("Location", f"http://127.0.0.1:{elsewhere}/stolen")]) as (port, seen),
    ):
        assert read(f"http:{port}/login", "status") == 302
    assert len(seen) == 1
    assert reached == []


@pytest.mark.parametrize(
    "subject",
    [
        "https://example.com/",
        "https:443@example.com/",
        "http:80example.com",
        "example.com:80/",
        "http:0/",
        "http:70000/",
        "ftp:21/",
        "http:80/ x",
    ],
)
def test_no_other_address_can_be_named(subject, monkeypatch):
    """CHK-02: the subject has no host; the request goes to the registered address alone."""

    def never(*args, **kwargs):
        raise AssertionError("no request is made")

    monkeypatch.setattr("httpx.AsyncClient.stream", never)
    with pytest.raises(UnknownError) as raised:
        read(subject, "status")
    assert raised.value.unknown.detail == "not an HTTP subject"


@pytest.mark.parametrize("key", ["set-cookie", "Cookie", "Authorization", "a b"])
def test_headers_that_may_hold_secrets_are_never_read(key):
    with pytest.raises(UnknownError):
        read("http:80/", key, FactType.TEXT)


def certificate(tmp_path):
    """A certificate for 127.0.0.1 that no CA signed, and a context that trusts it alone."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "web1 test")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(cert_path, key_path)
    trusting = ssl.create_default_context(cafile=str(cert_path))
    return server, trusting


def test_a_certificate_that_cannot_be_verified_gives_unknown(tmp_path, monkeypatch):
    """2026-12-19: certificates are checked against this computer's CAs."""
    server, trusting = certificate(tmp_path)
    with serving(tls=server) as (port, seen):
        with pytest.raises(UnknownError) as raised:
            read(f"https:{port}/", "status")
        assert raised.value.unknown.reason is UnknownReason.CONNECTION_FAILED
        assert raised.value.unknown.detail == "the certificate could not be verified"
        assert seen == []
        # A certificate the CAs vouch for is read.
        monkeypatch.setattr("agent.probes.http_probe.tls_context", lambda: trusting)
        assert read(f"https:{port}/", "status") == 200


def test_proxies_in_the_environment_are_not_used(monkeypatch):
    """A request for a server's address must not go to anyone else."""
    with serving() as (proxy, proxied), serving() as (port, seen):
        monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{proxy}")
        monkeypatch.setenv("ALL_PROXY", f"http://127.0.0.1:{proxy}")
        assert read(f"http:{port}/", "status") == 200
    assert proxied == []
    assert len(seen) == 1


def test_a_server_that_never_answers_ends_in_time(monkeypatch):
    """SEC-03: a server that takes the connection and says nothing gives an unknown, in time."""
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    monkeypatch.setattr("agent.probes.http_probe.HTTP_SECONDS", 0.2)
    started = time.monotonic()
    try:
        with pytest.raises(UnknownError) as raised:
            read(f"http:{port}/", "status")
    finally:
        listener.close()
    assert time.monotonic() - started < 5
    assert (raised.value.unknown.reason, raised.value.unknown.detail) == (
        UnknownReason.TIMED_OUT,
        "no answer in time",
    )
    assert "127.0.0.1" not in str(raised.value)
