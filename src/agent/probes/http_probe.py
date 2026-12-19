import re
import ssl

import httpx

from agent.access import Target
from agent.probes.fact_spec import FactSpec, Value
from agent.probes.fact_type import FactType
from agent.probes.probe import Probe
from agent.results import UnknownError, UnknownReason

# The subject of an HTTP fact: a scheme, a port and a path, and never a host (SEC-02).
HTTP_SUBJECT = re.compile(r"(?P<scheme>https?):(?P<port>[1-9][0-9]{0,4})(?P<path>/[!-~]*)?")

# A header name. Its value is read as a TEXT or VERSION fact, or its presence as a BOOLEAN one.
HEADER = re.compile(r"[A-Za-z0-9-]{1,64}")
HEADER_SHAPES = (FactType.BOOLEAN, FactType.TEXT, FactType.VERSION)

# Headers that may hold secrets, such as session cookies: never read (SEC-04).
SECRET_HEADERS = frozenset({"set-cookie", "cookie", "authorization", "proxy-authorization"})

# How long a request may take (SEC-03).
HTTP_SECONDS = 10.0


def tls_context() -> ssl.SSLContext:
    """Certificates are checked against this computer's CAs, for the registered name (2026-12-19).

    A server whose certificate cannot be checked, such as a self-signed one, gives unknown values.
    """
    return ssl.create_default_context()


class HttpProbe(Probe):
    name = "http"
    label = "HTTP response"

    async def read(self, target: Target, spec: FactSpec) -> Value:
        """GET `spec.subject`, such as https:443/status, from outside the server.

        `spec.key` is status or the name of a header. The body is never kept. Never follow
        redirects (CHK-02).

        The request goes to the registered address alone (SEC-02), with no proxy from the
        environment. The body is never read. A header's presence is a BOOLEAN fact; its value is a
        TEXT or VERSION one, unknown if the response has no such header.
        """
        url = _url(spec, target.server.address)
        try:
            async with (
                httpx.AsyncClient(
                    verify=tls_context(),
                    follow_redirects=False,
                    trust_env=False,
                    timeout=HTTP_SECONDS,
                ) as client,
                client.stream("GET", url, headers={"User-Agent": "vuln-agent"}) as response,
            ):
                status, headers = response.status_code, response.headers
        except httpx.TimeoutException:
            raise UnknownError(spec.name, UnknownReason.TIMED_OUT, "no answer in time") from None
        except httpx.HTTPError as error:
            detail = (
                "the certificate could not be verified"
                if _certificate(error)
                else "the request failed"
            )
            raise UnknownError(spec.name, UnknownReason.CONNECTION_FAILED, detail) from None
        if spec.key == "status":
            return status
        if spec.type is FactType.BOOLEAN:
            return spec.key in headers
        if spec.key not in headers:
            detail = "the response has no such header"
            raise UnknownError(spec.name, UnknownReason.NOT_COLLECTED, detail)
        return headers[spec.key]


def _url(spec: FactSpec, address: str) -> httpx.URL:
    """The URL of the request: on the registered address, whatever the subject says."""
    match = HTTP_SUBJECT.fullmatch(spec.subject)
    if match is None or int(match["port"]) > 65535:
        raise UnknownError(spec.name, UnknownReason.COLLECTION_FAILED, "not an HTTP subject")
    if spec.key != "status" and (
        not HEADER.fullmatch(spec.key) or spec.key.lower() in SECRET_HEADERS
    ):
        raise UnknownError(spec.name, UnknownReason.COLLECTION_FAILED, "not a header to read")
    host = f"[{address}]" if ":" in address else address
    port = int(match["port"])
    url = httpx.URL(f"{match['scheme']}://{host}:{port}{match['path'] or '/'}")
    if url.host != address.lower().strip("[]") or url.port not in (port, None):
        raise UnknownError(spec.name, UnknownReason.COLLECTION_FAILED, "not an HTTP subject")
    return url


def _certificate(error: BaseException) -> bool:
    """Whether the request failed because the certificate could not be verified."""
    seen: BaseException | None = error
    while seen is not None:
        if isinstance(seen, ssl.SSLCertVerificationError):
            return True
        seen = seen.__cause__ or seen.__context__
    return False
