import json
import re
import tarfile
import tempfile
from asyncio import to_thread
from typing import IO

import httpx

from agent.advisories.advisory_error import AdvisoryError
from agent.advisories.limited_download import too_large

# The records of the CVEs the kernel's own team publishes, as one archive of their git repository.
URL = "https://git.kernel.org/pub/scm/linux/security/vulns.git/snapshot/vulns-master.tar.gz"
TIMEOUT = httpx.Timeout(120.0, connect=30.0)
# The archive has about 40 MiB and its largest record far less than 1 MiB (2026-12).
MOST_ARCHIVE_BYTES = 512 * 1024**2
MOST_RECORD_BYTES = 8 * 1024**2
MOST_MEMBERS = 2_000_000
_RECORD = re.compile(r"[^/]+/cve/published/\d{4}/(CVE-\d{4}-\d{4,})\.json")
_FILE = re.compile(r"[\w.+,@-]+(?:/[\w.+,@-]+)+")


class KernelCveClient:
    """Downloads which source files each CVE of the kernel is in (#99).

    The request names nothing of ours: no server, package or vulnerability (VUL-01). The archive
    is read as a stream and never unpacked to disk. Raises AdvisoryError if the download fails or
    cannot be read, with the error's type only.
    """

    def __init__(self, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._transport = transport

    async def fetch(self) -> dict[str, tuple[str, ...]]:
        """The source files each CVE's fix changed. An archive without any record is refused, so it
        never replaces what was kept before."""
        with tempfile.TemporaryFile() as archive:
            await self._download(archive)
            try:
                found = await to_thread(_read, archive)
            except (tarfile.TarError, OSError, EOFError, ValueError, KeyError, TypeError) as error:
                raise AdvisoryError(
                    f"The kernel's CVE records cannot be read ({type(error).__name__})"
                ) from None
        if not found:
            raise AdvisoryError("The kernel's CVE records cannot be read: there are none")
        return found

    async def _download(self, file: IO[bytes]) -> None:
        try:
            async with (
                httpx.AsyncClient(timeout=TIMEOUT, transport=self._transport) as client,
                client.stream("GET", URL) as response,
            ):
                if response.status_code != httpx.codes.OK:
                    raise AdvisoryError(
                        f"Could not download the kernel's CVE records: HTTP {response.status_code}"
                    )
                size = 0
                async for chunk in response.aiter_bytes():
                    size += len(chunk)
                    if size > MOST_ARCHIVE_BYTES:
                        raise AdvisoryError(too_large(MOST_ARCHIVE_BYTES))
                    file.write(chunk)
        except httpx.HTTPError as error:
            raise AdvisoryError(
                f"Could not download the kernel's CVE records ({type(error).__name__})"
            ) from None
        file.seek(0)


def _read(archive: IO[bytes]) -> dict[str, tuple[str, ...]]:
    found = {}
    with tarfile.open(fileobj=archive, mode="r|gz") as records:
        for count, member in enumerate(records):
            if count > MOST_MEMBERS:
                raise ValueError("too many files")
            named = _RECORD.fullmatch(member.name)
            if named is None or not member.isfile() or member.size > MOST_RECORD_BYTES:
                continue
            content = records.extractfile(member)
            if content is not None and (files := _files(json.load(content))):
                found[named[1]] = files
    return found


def _files(record: dict) -> tuple[str, ...]:
    """The files of a CVE 5 record, or none if one is not a plain path: a part of the list would
    pass for the whole."""
    files = {
        file
        for part in record["containers"]["cna"].get("affected", ())
        for file in part.get("programFiles", ())
    }
    if not all(isinstance(f, str) and _FILE.fullmatch(f) and ".." not in f for f in files):
        return ()
    return tuple(sorted(files))
