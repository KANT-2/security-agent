import asyncio
import json
import tempfile
import zipfile
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from typing import IO, Any
from urllib.parse import quote

import httpx

from agent.advisories.advisory import Advisory
from agent.advisories.advisory_error import AdvisoryError
from agent.advisories.affected_range import AffectedRange
from agent.advisories.limited_download import limited_get, too_large
from agent.advisories.severity_rating import osv_severity

BASE_URL = "https://osv-vulnerabilities.storage.googleapis.com"

# Records fetched at once when only the changes are downloaded.
FETCH_BATCH = 32
# Records read from all.zip in one go, away from the event loop.
READ_BATCH = 500
TIMEOUT = httpx.Timeout(60.0, connect=30.0)
# The most bytes read of one record, and kept of an all.zip, so that data gone wrong fills neither
# the memory nor the disk (SEC-06). The largest are far below.
MOST_DETAILS = 8_000
MOST_RECORD_BYTES = 64 * 1024**2
MOST_ARCHIVE_BYTES = 8 * 1024**3
# Ranges of these types compare versions; GIT ranges name commits instead.
_VERSION_RANGES = frozenset({"ECOSYSTEM", "SEMVER"})
# Ecosystems whose affected releases are kept beside the ranges: only a jar can be known by its file
# name alone, and they tell whether it is the library (Advisory.releases). They take much room.
_RELEASES_KEPT = frozenset({"Maven"})


class OsvClient:
    """Downloads OSV data. Raises AdvisoryError if a download fails.

    Requests name only an ecosystem and record ids, never a server or a package (VUL-01).
    """

    def __init__(self, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._transport = transport

    async def fetch_all(self, ecosystem: str) -> AsyncIterator[Advisory]:
        """Yield every record of an ecosystem from its all.zip.

        `ecosystem` is the name without its release, such as Debian. The archive is kept in a
        temporary file while it is read, as some are larger than a gigabyte.
        """
        with tempfile.TemporaryFile() as archive:
            await self._download(ecosystem, archive)
            try:
                with zipfile.ZipFile(archive) as records:
                    names = records.namelist()
                    for start in range(0, len(names), READ_BATCH):
                        batch = names[start : start + READ_BATCH]
                        for advisory in await asyncio.to_thread(_read, records, batch):
                            yield advisory
            except (zipfile.BadZipFile, ValueError, KeyError, TypeError, AttributeError) as error:
                raise AdvisoryError(
                    f"The {ecosystem} data from OSV cannot be read ({type(error).__name__})"
                ) from None

    async def changed_ids(self, ecosystem: str, since: datetime) -> list[str]:
        """Return the records changed after a time, from modified_id.csv.

        The file lists the newest first, so reading stops at the first older record.
        """
        changed = []
        url = f"{_path(ecosystem)}/modified_id.csv"
        try:
            async with self._client() as client, client.stream("GET", url) as response:
                _check(response, ecosystem)
                async for line in response.aiter_lines():
                    modified, _, record = line.strip().partition(",")
                    if not record:
                        continue
                    if _time(modified) <= since:
                        break
                    changed.append(record)
        except httpx.HTTPError as error:
            raise AdvisoryError(_failed(ecosystem, error)) from None
        except ValueError:
            raise AdvisoryError(f"The {ecosystem} change list from OSV cannot be read") from None
        return changed

    async def fetch(self, ecosystem: str, ids: list[str]) -> AsyncIterator[Advisory]:
        """Yield single records, including withdrawn ones.

        A record that affects no package, or no longer exists, is yielded as one withdrawn
        Advisory without an ecosystem or package, so that stores drop what they had of it.
        """
        async with self._client() as client:
            for start in range(0, len(ids), FETCH_BATCH):
                batch = ids[start : start + FETCH_BATCH]
                records = await asyncio.gather(
                    *(self._record(client, ecosystem, record) for record in batch)
                )
                for record_id, record in zip(batch, records, strict=True):
                    try:
                        advisories = list(_advisories(record)) if record is not None else []
                    except (KeyError, TypeError, AttributeError):
                        raise AdvisoryError(
                            f"A {ecosystem} record from OSV cannot be read"
                        ) from None
                    for advisory in advisories or [Advisory(record_id, "", "", withdrawn=True)]:
                        yield advisory

    async def _record(
        self, client: httpx.AsyncClient, ecosystem: str, record: str
    ) -> dict[str, Any] | None:
        try:
            response = await limited_get(
                client, f"{_path(ecosystem)}/{quote(record, safe='')}.json", MOST_RECORD_BYTES
            )
            if response.status_code == httpx.codes.NOT_FOUND:
                return None
            _check(response, ecosystem)
            return response.json()
        except httpx.HTTPError as error:
            raise AdvisoryError(_failed(ecosystem, error)) from None
        except ValueError:
            raise AdvisoryError(f"A {ecosystem} record from OSV cannot be read") from None

    async def _download(self, ecosystem: str, file: IO[bytes]) -> None:
        url = f"{_path(ecosystem)}/all.zip"
        try:
            async with self._client() as client, client.stream("GET", url) as response:
                _check(response, ecosystem)
                size = 0
                async for chunk in response.aiter_bytes():
                    size += len(chunk)
                    if size > MOST_ARCHIVE_BYTES:
                        raise AdvisoryError(too_large(MOST_ARCHIVE_BYTES))
                    file.write(chunk)
        except httpx.HTTPError as error:
            raise AdvisoryError(_failed(ecosystem, error)) from None
        file.seek(0)

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(base_url=BASE_URL, timeout=TIMEOUT, transport=self._transport)


def _path(ecosystem: str) -> str:
    return quote(ecosystem, safe="")


def _check(response: httpx.Response, ecosystem: str) -> None:
    if response.status_code != httpx.codes.OK:
        raise AdvisoryError(
            f"Could not download the {ecosystem} data from OSV: HTTP {response.status_code}"
        )


def _failed(ecosystem: str, error: Exception) -> str:
    return f"Could not download the {ecosystem} data from OSV ({type(error).__name__})"


def _time(text: str) -> datetime:
    """A time in modified_id.csv, such as 2026-12-16T10:00:05.910242885Z, to the microsecond."""
    whole, _, fraction = text.removesuffix("Z").partition(".")
    return datetime.fromisoformat(f"{whole}.{(fraction + '000000')[:6]}").replace(tzinfo=UTC)


def _read(records: zipfile.ZipFile, names: list[str]) -> list[Advisory]:
    advisories: list[Advisory] = []
    for name in names:
        # What the archive says of a file's size also bounds what is unpacked of it.
        if records.getinfo(name).file_size > MOST_RECORD_BYTES:
            raise AdvisoryError(too_large(MOST_RECORD_BYTES))
        advisories.extend(_advisories(json.loads(records.read(name))))
    return advisories


def _advisories(record: dict[str, Any]) -> Iterator[Advisory]:
    """One Advisory for each package a record affects."""
    record_id = record["id"]
    aliases = tuple(dict.fromkeys([*record.get("aliases", ()), *record.get("upstream", ())]))
    details = shortened(str(record.get("details") or "").strip())
    for affected in record.get("affected", ()):
        package = affected.get("package") or {}
        if not package.get("ecosystem") or not package.get("name"):
            continue
        ranges = tuple(
            interval
            for affected_range in affected.get("ranges", ())
            if affected_range.get("type") in _VERSION_RANGES
            for interval in _intervals(affected_range.get("events", ()))
        )
        listed = tuple(affected.get("versions", ()))
        yield Advisory(
            record_id,
            package["ecosystem"],
            package["name"],
            ranges,
            () if ranges else listed,
            aliases,
            record.get("summary", ""),
            record_id.startswith("MAL-"),
            bool(record.get("withdrawn")),
            published_at(record.get("published")),
            listed if package["ecosystem"] in _RELEASES_KEPT else (),
            osv_severity(record, affected),
            details,
        )


def shortened(text: str) -> str:
    """A description short enough to keep for each of hundreds of thousands of records."""
    return text if len(text) <= MOST_DETAILS else f"{text[: MOST_DETAILS - 1]}…"


def published_at(value: object) -> datetime | None:
    """When a record was published, in UTC, from OSV's RFC 3339 time. None if it has none.

    A time that cannot be read is None too, so one odd record does not stop a download: such a
    record is never new (AGT-05).
    """
    if not isinstance(value, str):
        return None
    try:
        published = datetime.fromisoformat(value)
    except ValueError:
        return None
    if published.tzinfo is None:
        return published.replace(tzinfo=UTC)
    return published.astimezone(UTC)


def _intervals(events: list[dict[str, str]]) -> Iterator[AffectedRange]:
    """Pair each introduced version with the fix or last affected version after it.

    A second fix in a row, as some Alpine records have, does not reopen the range.
    """
    introduced = None
    for event in events:
        if "introduced" in event:
            if introduced is not None:
                yield AffectedRange(introduced)
            introduced = event["introduced"]
        elif introduced is not None and "fixed" in event:
            yield AffectedRange(introduced, fixed=event["fixed"])
            introduced = None
        elif introduced is not None and "last_affected" in event:
            yield AffectedRange(introduced, last_affected=event["last_affected"])
            introduced = None
    if introduced is not None:
        yield AffectedRange(introduced)
