import asyncio
import contextlib
import re

from agent.access import Target
from agent.probes.fact_spec import FactSpec, Value
from agent.probes.fact_type import FactType
from agent.probes.probe import Probe
from agent.results import UnknownError, UnknownReason

# What the TCP probe reads, and the shape of each.
TCP_STATES = {"open": FactType.BOOLEAN, "product": FactType.TEXT, "version": FactType.VERSION}

# A port, as the subject of a TCP fact.
PORT = re.compile(r"[1-9][0-9]{0,4}")

# How long connecting, and waiting for the first response, may take (SEC-03).
CONNECT_SECONDS = 5.0
BANNER_SECONDS = 5.0

# The most of a banner read. An SSH identification line is at most 255 bytes, and a server may send
# other lines before it (RFC 4253).
BANNER_BYTES = 8192

# The identification line of an SSH server. The software version is printable ASCII without spaces
# or minus signs; the comments after it are dropped.
SSH_ID = re.compile(rb"SSH-(?:2\.0|1\.99)-(?P<software>[!-,.-~]{1,200})(?:[ \r\n]|$)")
PRODUCT = re.compile(r"[A-Za-z][A-Za-z0-9_.+]{0,63}")
VERSION = re.compile(r"[0-9][A-Za-z0-9_.+~]{0,63}")


class TcpProbe(Probe):
    name = "tcp"
    label = "TCP port and banner"

    async def read(self, target: Target, spec: FactSpec) -> Value:
        """Read the port in `spec.subject`, from outside the server. `spec.key` is open, product or
        version.

        Only listen for the first response; send nothing (SEC-03). The banner is parsed into product
        and version, and the raw text is dropped (SEC-04).

        It connects to the registered address only (SEC-02). A refused connection is a closed port;
        no answer at all cannot tell (CHK-04). Product and version come from SSH banners alone,
        whose form is fixed (2026-12-19).
        """
        if spec.key not in TCP_STATES:
            raise UnknownError(spec.name, UnknownReason.COLLECTION_FAILED, "not a port state")
        if not PORT.fullmatch(spec.subject) or int(spec.subject) > 65535:
            raise UnknownError(spec.name, UnknownReason.COLLECTION_FAILED, "not a port")
        try:
            async with asyncio.timeout(CONNECT_SECONDS):
                reader, writer = await asyncio.open_connection(
                    target.server.address, int(spec.subject), limit=BANNER_BYTES
                )
        except ConnectionRefusedError:
            if spec.key == "open":
                return False
            raise UnknownError(
                spec.name, UnknownReason.NOT_COLLECTED, "the port is closed"
            ) from None
        except TimeoutError:
            raise UnknownError(
                spec.name, UnknownReason.TIMED_OUT, "no answer to the connection"
            ) from None
        except OSError:
            raise UnknownError(
                spec.name, UnknownReason.CONNECTION_FAILED, "the server could not be reached"
            ) from None
        try:
            if spec.key == "open":
                return True
            software = await _ssh_software(reader, spec)
        finally:
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()
        return _part(software, spec)


async def _ssh_software(reader: asyncio.StreamReader, spec: FactSpec) -> str:
    """The software version in the SSH identification line. Nothing else read is kept."""
    seen = 0
    try:
        async with asyncio.timeout(BANNER_SECONDS):
            while seen < BANNER_BYTES:
                line = await reader.readline()
                if not line:
                    break
                seen += len(line)
                if match := SSH_ID.match(line):
                    return match["software"].decode("ascii")
    except TimeoutError:
        raise UnknownError(spec.name, UnknownReason.TIMED_OUT, "the port sent no banner") from None
    except (ValueError, OSError):
        pass
    detail = "product and version are read from SSH banners alone"
    raise UnknownError(spec.name, UnknownReason.NOT_COLLECTED, detail)


def _part(software: str, spec: FactSpec) -> str:
    """The product or version of an SSH software version, such as OpenSSH and 9.2p1."""
    product, _, version = software.rpartition("_")
    if not product or not VERSION.fullmatch(version):
        product, version = software, ""
    value = product if spec.key == "product" else version
    if not (PRODUCT if spec.key == "product" else VERSION).fullmatch(value):
        detail = f"the banner has no {spec.key} this agent reads"
        raise UnknownError(spec.name, UnknownReason.NOT_COLLECTED, detail)
    return value
