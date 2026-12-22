import re

import httpx

from agent.advisories.advisory_error import AdvisoryError
from agent.advisories.limited_download import limited_get

# CISA's Known Exploited Vulnerabilities catalog, as cisagov/kev-data publishes it (AGT-05).
KEV_URL = (
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
)
TIMEOUT = httpx.Timeout(60.0, connect=30.0)
# The list has about 2 MiB (2026-12).
MOST_BYTES = 64 * 1024**2
_CVE = re.compile(r"CVE-\d{4}-\d{4,}")


class KevClient:
    """Downloads the CVE ids of CISA's Known Exploited Vulnerabilities catalog (AGT-05).

    The request names nothing of ours: no server, package or vulnerability (VUL-01). Raises
    AdvisoryError if the download fails or the list cannot be read, with the error's type only.
    """

    def __init__(self, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._transport = transport

    async def fetch(self) -> frozenset[str]:
        """The CVE ids in the catalog. A list without any is refused as unreadable, so it never
        replaces the one kept before (proposal)."""
        try:
            async with httpx.AsyncClient(timeout=TIMEOUT, transport=self._transport) as client:
                response = await limited_get(client, KEV_URL, MOST_BYTES)
        except httpx.HTTPError as error:
            raise AdvisoryError(
                f"Could not download the KEV list ({type(error).__name__})"
            ) from None
        if response.status_code != httpx.codes.OK:
            raise AdvisoryError(f"Could not download the KEV list: HTTP {response.status_code}")
        try:
            entries = response.json()["vulnerabilities"]
            ids = frozenset(
                entry["cveID"]
                for entry in entries
                if isinstance(entry.get("cveID"), str) and _CVE.fullmatch(entry["cveID"])
            )
        except (ValueError, KeyError, TypeError, AttributeError):
            raise AdvisoryError("The KEV list cannot be read") from None
        if not ids:
            raise AdvisoryError("The KEV list cannot be read: it has no CVE ids")
        return ids
