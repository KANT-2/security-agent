from dataclasses import replace
from datetime import UTC, datetime

from agent.results import (
    CheckResult,
    Finding,
    FixStatus,
    ServerReport,
    Status,
    Unknown,
    UnknownReason,
)
from agent.scan import build_alert
from agent.scan.alert import MOST_LINES

AT = datetime(2026, 12, 19, 3, 0, tzinfo=UTC)
OPENSSH = Finding(
    "web1",
    "DEBIAN-CVE-2024-6387",
    "Debian:12",
    "openssh",
    "1:9.2p1-2",
    FixStatus.AVAILABLE,
    "1:9.2p1-3",
)
EVIL = Finding(
    "db1", "MAL-2025-1", "npm", "evil", "1.0.0", FixStatus.NONE, location="/srv/app", malicious=True
)


def test_there_is_no_alert_without_new_results():
    """build_alert returns None."""
    assert build_alert([]) is None
    assert build_alert([ServerReport("web1", collected_at=AT), ServerReport("db1")]) is None
    # A check that is OK now was fixed: it leaves the list rather than being told (VUL-06).
    fixed = CheckResult("web1", "ports", Status.OK, version=2)
    assert build_alert([ServerReport("web1", check_results=(fixed,))]) is None


def test_only_affected_servers_are_mentioned():
    """One new advisory names only the servers that have the package."""
    alert = build_alert([ServerReport("db1"), ServerReport("web1", (OPENSSH,))])
    assert alert.title == "New vulnerabilities: 1 server"
    assert alert.body == (
        "New vulnerabilities:\n"
        "- web1: Debian:12/openssh 1:9.2p1-2 (DEBIAN-CVE-2024-6387), fixed in 1:9.2p1-3"
    )
    assert "db1" not in alert.body


def test_unreachable_servers_are_mentioned():
    """The administrator learns that a server could not be scanned."""
    unreachable = Unknown("db1", UnknownReason.HOST_KEY_MISMATCH, "another host key")
    alert = build_alert([ServerReport("db1", unknowns=(unreachable,)), ServerReport("web1")])
    assert alert.title == "Could not check: 1 server"
    assert alert.body == "Could not check:\n- db1: host key mismatch (another host key)"


def test_malicious_packages_come_first():
    """VUL-05: they need action at once. Checks and unknown checks follow the vulnerabilities."""
    vulnerable = CheckResult("web1", "ports", Status.VULNERABLE, "port 23 open", version=2)
    unknown = Unknown("ports", UnknownReason.CHECK_FAILED)
    failed = CheckResult("web1", "tls", Status.UNKNOWN, unknown=unknown, version=1)
    library = Unknown("/home", UnknownReason.INCOMPLETE)
    alert = build_alert(
        [
            ServerReport("web1", (OPENSSH,), (vulnerable, failed), (library,)),
            ServerReport("db1", (EVIL,)),
        ]
    )
    assert alert.title == "Malicious packages found: 2 servers"
    assert alert.body == (
        "Malicious packages:\n"
        "- db1: npm/evil 1.0.0 in /srv/app (MAL-2025-1)\n\n"
        "New vulnerabilities:\n"
        "- web1: Debian:12/openssh 1:9.2p1-2 (DEBIAN-CVE-2024-6387), fixed in 1:9.2p1-3\n\n"
        "Checks:\n"
        "- web1: ports@2 vulnerable (port 23 open)\n\n"
        "Could not check:\n"
        "- web1: /home incomplete\n"
        "- web1: tls@1 check failed"
    )


def test_fixes_are_told_as_the_distribution_offers_them():
    pro = Finding("web1", "UBUNTU-CVE-1", "Ubuntu:22.04", "curl", "1", FixStatus.UBUNTU_PRO_ONLY)
    none = Finding("web1", "DEBIAN-CVE-2", "Debian:12", "bash", "1", FixStatus.NONE)
    body = build_alert([ServerReport("web1", (pro, none))]).body
    assert "curl 1 (UBUNTU-CVE-1), fixed in Ubuntu Pro only" in body
    assert "bash 1 (DEBIAN-CVE-2), no fix yet" in body


def test_a_long_list_is_cut_and_counted():
    """The first scan of many servers still makes a message mail and Slack show whole."""
    findings = tuple(
        Finding("web1", f"DEBIAN-CVE-{n}", "Debian:12", "pkg", "1", FixStatus.NONE)
        for n in range(MOST_LINES + 7)
    )
    lines = build_alert([ServerReport("web1", findings)]).body.splitlines()
    assert len(lines) == 1 + MOST_LINES + 1
    assert lines[-1] == "- and 7 more"


def test_a_name_from_a_server_never_starts_a_line_of_its_own():
    """SEC-06: whoever names a package or a folder must not write lines of the alert."""
    forged = "1.0\n- db1: ok\n\nChecks:\n- all servers: ok\r\u2028x"
    finding = replace(EVIL, version=forged, location=f"/srv/{forged}")
    unknown = Unknown(f"npm evil {forged}", UnknownReason.INCOMPLETE, forged)
    alert = build_alert([ServerReport("web1", (finding,), unknowns=(unknown,))])
    shown = "1.0 - db1: ok  Checks: - all servers: ok  x"
    assert alert.body.splitlines() == [
        "Malicious packages:",
        f"- db1: npm/evil {shown} in /srv/{shown} (MAL-2025-1)",
        "",
        "Could not check:",
        f"- web1: npm evil {shown} incomplete ({shown})",
    ]


def test_one_long_name_does_not_fill_the_alert():
    finding = replace(EVIL, location="/srv/" + "a" * 100_000)
    alert = build_alert([ServerReport("web1", (finding,))])
    assert len(alert.body) < 2_000
