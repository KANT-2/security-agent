"""#39: severities in reports, in the order of lists and in their totals."""

from agent.results import (
    Finding,
    FixStatus,
    ServerReport,
    Severity,
    finding_rank,
    format_report,
    severity_totals,
)


def finding(advisory_id, severity=None, fix=FixStatus.NONE, **more):
    return Finding(
        "web1", advisory_id, "Debian:12", "openssl", "3.0", fix, severity=severity, **more
    )


def test_a_list_goes_by_malicious_then_fix_then_severity():
    """What nobody rated yet is not hidden behind what is known to matter little."""
    fixable = finding("CVE-9", Severity.LOW, FixStatus.AVAILABLE)
    ordered = [
        finding("MAL-1", malicious=True),
        fixable,
        finding("CVE-1", Severity.CRITICAL),
        finding("CVE-2", Severity.HIGH),
        finding("CVE-3"),
        finding("CVE-4", Severity.MEDIUM),
        finding("CVE-5", Severity.LOW),
    ]
    mixed = ordered[3:] + ordered[:3]
    assert sorted(mixed, key=finding_rank) == ordered


def test_a_report_names_the_severity_and_what_it_was_lowered_from():
    lowered = finding("CVE-1", Severity.LOW, lowered_from=Severity.HIGH)
    text = format_report(
        ServerReport("web1", (lowered, finding("CVE-2"), finding("CVE-3", Severity.CRITICAL)))
    )
    assert "no fix yet: CVE-3 (critical), CVE-2, CVE-1 (low, lowered from high)" in text


def test_totals_count_what_is_not_rated():
    rated = [finding("CVE-1", Severity.LOW), finding("CVE-2", Severity.CRITICAL), finding("CVE-3")]
    evil = finding("MAL-1", malicious=True)
    assert severity_totals([*rated, evil]) == [("critical", 1), ("low", 1), ("not rated", 1)]
    assert severity_totals([finding("CVE-3"), evil]) == []
