"""#39: the severity of a record, read by code from the vulnerability data."""

import asyncio
from datetime import UTC, datetime

import pytest

from agent.advisories import Advisory, AdvisoryStore
from agent.advisories.nvd_feed import record
from agent.advisories.severity_rating import nvd_severity, osv_severity
from agent.results import Severity

LOW3 = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"
CRITICAL3 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
HIGH3 = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"
MEDIUM4 = "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"


def cvss(*vectors):
    return [{"type": f"CVSS_V{vector[5]}", "score": vector} for vector in vectors]


@pytest.mark.parametrize(
    ("fields", "affected", "expected"),
    [
        ({"severity": cvss(CRITICAL3)}, {}, Severity.CRITICAL),
        ({"severity": cvss(HIGH3)}, {}, Severity.HIGH),
        ({"severity": cvss(LOW3)}, {}, Severity.LOW),
        # Of two ratings by one version, the higher.
        ({"severity": cvss(LOW3, HIGH3)}, {}, Severity.HIGH),
        # The newest version decides.
        ({"severity": cvss(CRITICAL3, MEDIUM4)}, {}, Severity.MEDIUM),
        ({"severity": [{"type": "CVSS_V2", "score": "AV:N/AC:L/Au:N/C:P/I:P/A:P"}]}, {}, "high"),
        ({}, {"severity": cvss(HIGH3)}, Severity.HIGH),
        # Ubuntu, GitHub and AlmaLinux rate it themselves.
        ({"severity": [*cvss(CRITICAL3), {"type": "Ubuntu", "score": "negligible"}]}, {}, "low"),
        ({"severity": cvss(LOW3), "database_specific": {"severity": "MODERATE"}}, {}, "medium"),
        ({"id": "ALSA-2026:1", "summary": "Important: kernel security update"}, {}, "high"),
        ({"id": "RHSA-2026:1", "summary": "Important: kernel security update"}, {}, None),
        ({"id": "ALSA-2026:1", "summary": "kernel security update"}, {}, None),
        # Not rated, or not readable.
        ({}, {}, None),
        ({"severity": None, "database_specific": []}, {"severity": "high"}, None),
        ({"severity": ["high", {"type": "CVSS_V3", "score": "CVSS:3.1/AV:X"}]}, {}, None),
        ({"severity": [{"type": "CVSS_V3", "score": 9.8}]}, {}, None),
        ({"severity": [{"type": "CVSS_V3", "score": CRITICAL3 + "/E:X" * 200}]}, {}, None),
    ],
)
def test_osv_records_are_rated_as_their_source_rates_them(fields, affected, expected):
    assert osv_severity({"id": "CVE-2026-1", **fields}, affected) == expected


def test_nvd_rates_by_the_newest_cvss_and_its_own_rating_first():
    def metric(kind, severity):
        return {"type": kind, "cvssData": {"baseSeverity": severity}}

    own, other = metric("Primary", "MEDIUM"), metric("Secondary", "CRITICAL")
    assert nvd_severity({"cvssMetricV31": [other, own]}) is Severity.MEDIUM
    assert nvd_severity({"cvssMetricV31": [other]}) is Severity.CRITICAL
    assert nvd_severity({"cvssMetricV31": [own], "cvssMetricV40": [other]}) is Severity.CRITICAL
    old = {"type": "Primary", "baseSeverity": "HIGH", "cvssData": {"baseScore": 7.5}}
    assert nvd_severity({"cvssMetricV2": [old]}) is Severity.HIGH
    for nothing in (None, {}, [], {"cvssMetricV31": [{}]}, {"cvssMetricV31": "HIGH"}):
        assert nvd_severity(nothing) is None
    kept = record({"id": "CVE-1", "lastModified": "x", "metrics": {"cvssMetricV31": [own]}})
    assert kept.severity is Severity.MEDIUM


def test_data_kept_without_severities_is_downloaded_in_full_once_more(tmp_path):
    """Changes alone would leave the records that did not change without one."""
    store = AdvisoryStore(tmp_path / "advisories.db")
    at = datetime(2026, 12, 22, tzinfo=UTC)

    async def records():
        yield Advisory("CVE-1", "Debian:12", "openssl", severity=Severity.HIGH)
        yield Advisory("CVE-2", "Debian:12", "openssl")

    asyncio.run(store.replace("Debian:12", records(), at))
    assert [a.severity for a in store.find("Debian:12", "openssl")] == [Severity.HIGH, None]
    assert store.changes_since("Debian:12") == at
    with store._read() as connection:
        connection.execute("UPDATE releases SET format = 1")
    assert store.changes_since("Debian:12") is None
