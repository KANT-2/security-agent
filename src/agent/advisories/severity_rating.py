"""The severity of OSV and NVD records (#39).

A rating by whoever ships the package comes first: a distribution knows how it builds and uses
it. Without one, the CVSS vector says it, by the ranges of the CVSS specification.
"""

from collections.abc import Mapping
from functools import lru_cache
from typing import Any

from cvss import CVSS2, CVSS3, CVSS4
from cvss.exceptions import CVSSError

from agent.results import Severity, highest_severity

# The words the sources rate with: Ubuntu's priorities, GitHub's and Red Hat's ratings, and CVSS's.
_WORDS = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "important": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "moderate": Severity.MEDIUM,
    "low": Severity.LOW,
    "negligible": Severity.LOW,
    "none": Severity.LOW,
}
# The newest version of CVSS a record has decides.
_VECTORS = (("CVSS_V4", CVSS4), ("CVSS_V3", CVSS3), ("CVSS_V2", CVSS2))
_NVD_METRICS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")
# No CVSS vector is near this long: a longer one is not one.
_LONGEST_VECTOR = 400


def osv_severity(record: Mapping[str, Any], affected: Mapping[str, Any]) -> Severity | None:
    """The severity of an OSV record for one of its packages, or None if it is not rated.

    Something that cannot be read counts as no rating, so one odd record stops no download.
    """
    ratings = [*_entries(affected.get("severity")), *_entries(record.get("severity"))]
    for rating in ratings:
        if rating.get("type") == "Ubuntu" and (rated := _word(rating.get("score"))):
            return rated
    specific = record.get("database_specific")
    if isinstance(specific, Mapping) and (rated := _word(specific.get("severity"))):
        return rated
    # AlmaLinux writes its rating only in front of the summary, as in "Important: kernel update".
    if str(record.get("id", "")).startswith("ALSA-"):
        rated = _word(str(record.get("summary", "")).partition(":")[0])
        if rated is not None:
            return rated
    for kind, _ in _VECTORS:
        rated = [
            severity
            for rating in ratings
            if rating.get("type") == kind
            and (severity := _vector_severity(kind, rating.get("score"))) is not None
        ]
        if rated:
            return highest_severity(rated)
    return None


def nvd_severity(metrics: object) -> Severity | None:
    """The severity of an NVD record from its metrics: NVD's own rating before that of others."""
    if not isinstance(metrics, Mapping):
        return None
    for name in _NVD_METRICS:
        found = _entries(metrics.get(name))
        for own in (True, False):
            rated = [
                severity
                for metric in found
                if (metric.get("type") == "Primary") is own
                and (severity := _metric_severity(metric)) is not None
            ]
            if rated:
                return highest_severity(rated)
    return None


def _metric_severity(metric: Mapping[str, Any]) -> Severity | None:
    data = metric.get("cvssData")
    inside = data.get("baseSeverity") if isinstance(data, Mapping) else None
    # CVSS 2 has its severity beside the data, as it is NVD's own.
    return _word(inside) or _word(metric.get("baseSeverity"))


def _entries(value: object) -> list[Mapping[str, Any]]:
    if not isinstance(value, list):
        return []
    return [each for each in value if isinstance(each, Mapping)]


def _word(value: object) -> Severity | None:
    return _WORDS.get(value.strip().lower()) if isinstance(value, str) else None


def _vector_severity(kind: str, vector: object) -> Severity | None:
    if not isinstance(vector, str) or len(vector) > _LONGEST_VECTOR:
        return None
    return _computed(kind, vector)


@lru_cache(maxsize=20_000)
def _computed(kind: str, vector: str) -> Severity | None:
    """Cached, as many records share a vector and a release has tens of thousands."""
    try:
        return _word(dict(_VECTORS)[kind](vector).severities()[0])
    except (CVSSError, ArithmeticError, LookupError, ValueError):
        return None
