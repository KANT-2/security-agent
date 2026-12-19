"""CHK-02: ports read from outside the server, here on this computer: never a real server."""

import asyncio
import socket
from unittest.mock import create_autospec

import pytest

from agent.access import RootReader, SshSession, Target
from agent.probes import FactSpec, FactType
from agent.probes.tcp_probe import TcpProbe
from agent.results import UnknownError, UnknownReason
from agent.servers import Server

SERVER = Server("web1", "127.0.0.1", "scan", "/keys/scan", "ssh-ed25519 AAAA")
SHAPES = {"open": FactType.BOOLEAN, "product": FactType.TEXT, "version": FactType.VERSION}
BANNER = b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2 hunter2\r\n"


def fact(port, key):
    return FactSpec(f"port.{key}", "tcp", str(port), SHAPES[key], key=key, reason="r")


def target():
    session = create_autospec(SshSession, instance=True)
    return Target(SERVER, session, create_autospec(RootReader, instance=True))


def free_port():
    """A port nothing listens on: bound, then closed."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def read_from(banner, *keys):
    """Read each key from a server on this computer that sends `banner`, and what it received."""
    received = []

    async def serve(reader, writer):
        if banner is not None:
            writer.write(banner)
            await writer.drain()
        try:
            received.append(await asyncio.wait_for(reader.read(100), 0.5))
        except TimeoutError:
            received.append(b"")
        writer.close()

    async def body():
        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server:
            results = []
            for key in keys:
                try:
                    results.append(await TcpProbe().read(target(), fact(port, key)))
                except UnknownError as error:
                    results.append(error.unknown)
            return results

    return asyncio.run(body()), received


def test_open_and_closed_ports_differ():
    """An open port also returns the product and version of its banner."""
    values, received = read_from(BANNER, "open", "product", "version")
    assert values == [True, "OpenSSH", "9.2p1"]
    # Nothing is sent to the port (SEC-03).
    assert set(received) == {b""}
    closed = fact(free_port(), "open")
    assert asyncio.run(TcpProbe().read(target(), closed)) is False


def test_raw_banner_is_dropped():
    """Text in the banner beyond product and version is kept nowhere."""
    values, _ = read_from(b"Welcome hunter2\r\n" + BANNER, "product", "version")
    assert values == ["OpenSSH", "9.2p1"]
    values, _ = read_from(b"220 hunter2 ESMTP Postfix\r\n", "product")
    [unknown] = values
    assert unknown.reason is UnknownReason.NOT_COLLECTED
    assert "hunter2" not in str(unknown) + unknown.detail


@pytest.mark.parametrize(
    ("banner", "product", "version"),
    [
        (b"SSH-2.0-dropbear_2022.83\r\n", "dropbear", "2022.83"),
        (b"SSH-2.0-OpenSSH_for_Windows_8.1\r\n", "OpenSSH_for_Windows", "8.1"),
        (b"SSH-1.99-Cisco_1.25\n", "Cisco", "1.25"),
        (b"SSH-2.0-Go\r\n", "Go", None),
    ],
)
def test_ssh_banners_are_split_into_product_and_version(banner, product, version):
    (found_product, found_version), _ = read_from(banner, "product", "version")
    assert found_product == product
    if version is None:
        assert found_version.reason is UnknownReason.NOT_COLLECTED
    else:
        assert found_version == version


def test_a_port_that_sends_nothing_has_no_banner(monkeypatch):
    monkeypatch.setattr("agent.probes.tcp_probe.BANNER_SECONDS", 0.2)
    values, _ = read_from(None, "open", "version")
    assert values[0] is True
    assert (values[1].reason, values[1].detail) == (
        UnknownReason.TIMED_OUT,
        "the port sent no banner",
    )


def test_no_answer_cannot_tell(monkeypatch):
    """CHK-04: a port that never answers is neither open nor closed."""

    async def silent(*args, **kwargs):
        await asyncio.sleep(10)

    monkeypatch.setattr("agent.probes.tcp_probe.CONNECT_SECONDS", 0.1)
    monkeypatch.setattr(asyncio, "open_connection", silent)
    with pytest.raises(UnknownError) as raised:
        asyncio.run(TcpProbe().read(target(), fact(22, "open")))
    assert raised.value.unknown.reason is UnknownReason.TIMED_OUT
    assert "127.0.0.1" not in str(raised.value) + raised.value.unknown.detail


@pytest.mark.parametrize("subject", ["0", "65536", "22,23", "example.com:22", "-1", ""])
def test_only_a_port_is_a_subject(subject, monkeypatch):
    """CHK-02: the address is always the registered one; a subject names a port alone."""

    async def never(*args, **kwargs):
        raise AssertionError("no connection is made")

    monkeypatch.setattr(asyncio, "open_connection", never)
    spec = FactSpec("p.open", "tcp", subject, FactType.BOOLEAN, key="open")
    with pytest.raises(UnknownError):
        asyncio.run(TcpProbe().read(target(), spec))
