from datetime import UTC, datetime

from agent.advisories.advisory import Advisory
from agent.advisories.nvd_matcher import NVD
from agent.advisories.nvd_record import NvdRecord


def nvd_advisory(record: NvdRecord, package: str) -> Advisory:
    """An NVD record as the record to classify for a package it was found in (AGT-05, #108).

    The id is the CVE id, with no aliases. The ecosystem is NVD and the package is the name the
    report gives, such as nginx, not NVD's product. The summary is NVD's description, which is
    outside input like an OSV summary (SEC-06). `published` is NVD's time, which it writes
    without a zone in UTC, or None if it cannot be read: such a record is never new. Its CPE
    ranges are left out, as the classification never sends ranges: matching is code's.
    """
    return Advisory(
        record.id,
        NVD,
        package,
        summary=record.description,
        published=_published(record.published),
        severity=record.severity,
    )


def _published(text: str) -> datetime | None:
    try:
        published = datetime.fromisoformat(text)
    except ValueError:
        return None
    return published.replace(tzinfo=UTC) if published.tzinfo is None else published
