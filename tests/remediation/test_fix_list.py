"""REM-01: a remediation conversation knows what is left to fix on its server."""

from dataclasses import replace

from agent.remediation import Impact, Restart, ServerImpact
from agent.remediation.fix_list import MOST_LISTED, format_fixes, package_fixes
from agent.results import FixStatus, Severity, Unknown, UnknownReason


def impact(advisory_id, package, fixed, severity=None, malicious=False, **more):
    found = ServerImpact(
        "web1",
        "Debian:12",
        package,
        "1.0-1",
        FixStatus.AVAILABLE if fixed else FixStatus.NONE,
        fixed,
        None,
        Restart.REBOOT if package == "linux" else Restart.SERVICES,
        severity=severity,
    )
    other = replace(found, server="db1", package="other-server-package")
    return Impact(advisory_id, (replace(found, **more), other), malicious)


IMPACTS = [
    impact("CVE-1", "nginx", None, Severity.CRITICAL),
    impact("CVE-2", "linux", "1.0-9", Severity.MEDIUM),
    impact("CVE-3", "linux", "1.0-10", Severity.HIGH),
    impact("CVE-4", "linux", None),
    impact("CVE-5", "curl", "1.0-2", Severity.LOW),
    impact("CVE-6", "vim", "1.0-2", suppressed=True),
]

LINUX = (
    "- linux (the kernel) 1.0-1: 3 vulnerabilities, worst high; 2 fixed by 1.0-10,"
    " runbook CVE-3; afterwards: reboot"
)
CURL = (
    "- curl 1.0-1: 1 vulnerabilities, worst low; 1 fixed by 1.0-2,"
    " runbook CVE-5; afterwards: services"
)


def test_packages_are_listed_once_with_the_runbook_that_fixes_the_most():
    text = format_fixes("web1", IMPACTS, None)
    assert text.splitlines() == [
        "To fix on web1:",
        LINUX,
        CURL,
        "- nginx 1.0-1: 1 vulnerabilities, worst critical; no fix to install yet, such as CVE-1",
        "An administrator suppressed 1 more.",
    ]


def test_the_kernel_is_found_by_that_word_and_others_by_name_or_id():
    assert "linux" in format_fixes("web1", IMPACTS, None, "Kernel")
    assert "curl" not in format_fixes("web1", IMPACTS, None, "kernel")
    assert "curl" in format_fixes("web1", IMPACTS, None, "cve-5")
    assert "nothing found with that name" in format_fixes("web1", IMPACTS, None, "samba")


def test_a_server_not_judged_in_full_is_never_told_as_done():
    """CHK-04."""
    unsettled = Unknown("web1", UnknownReason.INCOMPLETE)
    text = format_fixes("web1", [], unsettled)
    assert "This may not be all" in text
    assert "Scan it to know." in text


def test_a_malicious_package_comes_first_and_the_rest_are_counted():
    bad = impact("MAL-1", "evil", None, malicious=True)
    many = [impact(f"CVE-{n}", f"p{n:03}", "2") for n in range(MOST_LISTED + 4)]
    lines = format_fixes("web1", [*many, bad], None).splitlines()
    assert "a malicious package, to remove: MAL-1" in lines[1]
    assert lines[-1] == "- and 5 more packages: search by name"


def test_a_vulnerability_with_two_records_is_counted_once():
    """A GHSA and a PYSEC of one CVE both find the package: it is still one vulnerability."""
    ghsa = ServerImpact(
        "web1",
        "PyPI",
        "jinja2",
        "2.10",
        FixStatus.AVAILABLE,
        "2.10.1",
        "/srv/shop",
        Restart.APPLICATION,
        advisory_id="GHSA-1",
        severity=Severity.HIGH,
    )
    pysec = replace(ghsa, advisory_id="PYSEC-1", severity=None)
    newer = replace(ghsa, advisory_id="GHSA-2", fixed_version="3.1.6", severity=Severity.LOW)
    impacts = [Impact("CVE-1", (ghsa, pysec)), Impact("CVE-2", (newer,))]
    [fix] = package_fixes("web1", impacts)
    assert (fix.advisories, fix.fixable, fix.severity) == (("CVE-1", "CVE-2"), 2, Severity.HIGH)
    # Suppressing the package still covers every record of it, or the other would alert (AGT-04).
    assert [found.advisory_id for _, found in fix.found] == ["GHSA-1", "PYSEC-1", "GHSA-2"]
    assert format_fixes("web1", impacts, None).splitlines()[1] == (
        "- jinja2 2.10 in /srv/shop: 2 vulnerabilities, worst high; 2 fixed by 3.1.6,"
        " runbook CVE-2; afterwards: application"
    )
