"""Reading NVD's JSON 2.0 feed files (#108).

A year's file is hundreds of megabytes once uncompressed, so records are read one at a time from
the compressed file, never as a whole.
"""

import gzip
import hashlib
import zlib
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import ijson

from agent.advisories.advisory_error import AdvisoryError
from agent.advisories.nvd_configuration import NvdConfiguration
from agent.advisories.nvd_cpe_match import NvdCpeMatch
from agent.advisories.nvd_feed_meta import NvdFeedMeta
from agent.advisories.nvd_node import NvdNode
from agent.advisories.nvd_record import NvdRecord
from agent.advisories.severity_rating import nvd_severity

CHUNK = 1 << 20
# Errors of a file that is not the gzip-compressed JSON a feed should be.
_UNREADABLE = (OSError, EOFError, zlib.error, ijson.JSONError, KeyError, TypeError, ValueError)


def verify(feed: str, path: Path, meta: NvdFeedMeta) -> None:
    """Raise AdvisoryError unless the uncompressed file has the size and SHA-256 of its .meta."""
    digest, size = hashlib.sha256(), 0
    try:
        with gzip.open(path, "rb") as file:
            while chunk := file.read(CHUNK):
                digest.update(chunk)
                size += len(chunk)
                if size > meta.size:
                    break
    except (OSError, EOFError, zlib.error) as error:
        raise AdvisoryError(
            f"The NVD {feed} file cannot be read ({type(error).__name__})"
        ) from None
    if size != meta.size or digest.hexdigest().upper() != meta.sha256:
        raise AdvisoryError(f"The NVD {feed} file does not match its checksum")


def read_records(feed: str, path: Path) -> Iterator[NvdRecord]:
    """The records of a feed file. Raises AdvisoryError if it cannot be read."""
    try:
        with gzip.open(path, "rb") as file:
            for item in ijson.items(file, "vulnerabilities.item", use_float=True):
                yield record(item["cve"])
    except _UNREADABLE as error:
        raise AdvisoryError(
            f"The NVD {feed} file cannot be read ({type(error).__name__})"
        ) from None


def record(cve: dict[str, Any]) -> NvdRecord:
    """What is kept of a CVE in NVD's JSON 2.0 format. References are dropped, and of the
    metrics only the severity is kept (#39)."""
    description = next(
        (d["value"] for d in cve.get("descriptions", ()) if d.get("lang") == "en"), ""
    )
    return NvdRecord(
        cve["id"],
        cve["lastModified"],
        cve.get("published", ""),
        description,
        cve.get("vulnStatus") == "Rejected",
        tuple(_configuration(c) for c in cve.get("configurations", ())),
        nvd_severity(cve.get("metrics")),
    )


def _configuration(configuration: dict[str, Any]) -> NvdConfiguration:
    return NvdConfiguration(
        configuration.get("operator", ""),
        bool(configuration.get("negate", False)),
        tuple(_node(n) for n in configuration.get("nodes", ())),
    )


def _node(node: dict[str, Any]) -> NvdNode:
    return NvdNode(
        node.get("operator", "OR"),
        bool(node.get("negate", False)),
        tuple(_match(m) for m in node.get("cpeMatch", ())),
    )


def _match(match: dict[str, Any]) -> NvdCpeMatch:
    return NvdCpeMatch(
        match["criteria"],
        bool(match["vulnerable"]),
        match.get("versionStartIncluding", ""),
        match.get("versionStartExcluding", ""),
        match.get("versionEndIncluding", ""),
        match.get("versionEndExcluding", ""),
    )
