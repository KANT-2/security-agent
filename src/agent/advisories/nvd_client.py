import asyncio
from pathlib import Path

import httpx

from agent.advisories.advisory_error import AdvisoryError
from agent.advisories.nvd_feed import verify
from agent.advisories.nvd_feed_meta import NvdFeedMeta

BASE_URL = "https://nvd.nist.gov/feeds/json/cve/2.0"
TIMEOUT = httpx.Timeout(120.0, connect=30.0)


class NvdClient:
    """Downloads NVD's JSON 2.0 feed files, without an account or API key (#108).

    A request names only a feed, such as 2024 or modified: never a server, package or product
    (VUL-01, SEC-04). Raises AdvisoryError if a download fails, with the error's type only.
    """

    def __init__(self, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._transport = transport

    async def meta(self, feed: str) -> NvdFeedMeta | None:
        """The .meta of a feed, or None if NVD has no such feed, as a new year may not yet."""
        try:
            async with self._client() as client:
                response = await client.get(f"nvdcve-2.0-{feed}.meta")
        except httpx.HTTPError as error:
            raise AdvisoryError(_failed(feed, error)) from None
        if response.status_code == httpx.codes.NOT_FOUND:
            return None
        _check(response, feed)
        try:
            return NvdFeedMeta.parse(response.text)
        except (KeyError, ValueError):
            raise AdvisoryError(f"The NVD {feed} .meta file cannot be read") from None

    async def download(self, feed: str, meta: NvdFeedMeta, path: Path) -> None:
        """Save a feed's compressed file at `path`, and check it against its .meta."""
        try:
            async with (
                self._client() as client,
                client.stream("GET", f"nvdcve-2.0-{feed}.json.gz") as response,
            ):
                _check(response, feed)
                with path.open("wb") as file:
                    async for chunk in response.aiter_bytes():
                        file.write(chunk)
        except httpx.HTTPError as error:
            raise AdvisoryError(_failed(feed, error)) from None
        except OSError as error:
            raise AdvisoryError(
                f"The NVD {feed} file could not be saved ({type(error).__name__})"
            ) from None
        await asyncio.to_thread(verify, feed, path, meta)

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=f"{BASE_URL}/", timeout=TIMEOUT, transport=self._transport
        )


def _check(response: httpx.Response, feed: str) -> None:
    if response.status_code != httpx.codes.OK:
        raise AdvisoryError(f"Could not download the NVD {feed} data: HTTP {response.status_code}")


def _failed(feed: str, error: Exception) -> str:
    return f"Could not download the NVD {feed} data ({type(error).__name__})"
