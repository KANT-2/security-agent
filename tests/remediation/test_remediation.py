"""Looking up what fixing a vulnerability takes, for the command line and the agent (#62)."""

from pathlib import Path
from unittest.mock import create_autospec

import pytest

from agent.advisories import Advisory, AdvisoryStore
from agent.remediation import (
    Impact,
    ImpactAnalyzer,
    NoUpgradeTester,
    Remediation,
    RemediationError,
    Restart,
    RunbookWriter,
    ServerImpact,
    ServiceState,
    UpgradeAnalyzer,
    format_impact,
)
from agent.results import FixStatus, Unknown, UnknownReason
from agent.servers import Server, ServerError, ServerStore

ADDRESS = "10.0.0.5"


def _found(server):
    return ServerImpact(
        server,
        "Debian:12",
        "openssh",
        "1:9.2p1-2+deb12u2",
        FixStatus.AVAILABLE,
        "1:9.2p1-2+deb12u3",
        None,
        Restart.SERVICES,
        advisory_id="DEBIAN-CVE-2024-6387",
        services=(ServiceState("ssh", True),),
        unknowns=(Unknown("restart", UnknownReason.NOT_COLLECTED, "not read"),),
    )


IMPACT = Impact("CVE-2024-6387", (_found("web1"), _found("db1")), records=("DEBIAN-CVE-2024-6387",))


@pytest.fixture
def servers():
    store = create_autospec(ServerStore, instance=True)

    def get(name):
        if name not in ("web1", "db1", "mail1"):
            raise ServerError(f"No server is registered as {name}")
        return Server(name, ADDRESS, "scan", Path("/keys/scan"), "ssh-ed25519 AAAA")

    store.get.side_effect = get
    return store


@pytest.fixture
def advisories():
    store = create_autospec(AdvisoryStore, instance=True)
    store.find.return_value = [
        Advisory(
            "DEBIAN-CVE-2024-6387",
            "Debian:12",
            "openssh",
            aliases=("CVE-2024-6387",),
            summary="Remote code execution in sshd",
        )
    ]
    return store


@pytest.fixture
def remediation(servers, advisories):
    impacts = create_autospec(ImpactAnalyzer, instance=True)
    impacts.analyze.return_value = [IMPACT]
    impacts.not_settled.return_value = []
    writer = RunbookWriter(UpgradeAnalyzer(NoUpgradeTester()))
    return Remediation(servers, impacts, writer, advisories)


@pytest.mark.parametrize("advisory", ["CVE-2024-6387", "DEBIAN-CVE-2024-6387", " CVE-2024-6387 "])
def test_vulnerability_is_found_by_its_cve_or_record(remediation, advisory):
    assert remediation.impact(advisory) == IMPACT


def test_vulnerability_no_server_has_is_not_found(remediation):
    with pytest.raises(RemediationError, match="CVE-2000-0001"):
        remediation.impact("CVE-2000-0001")


NEVER = Unknown("mail1", UnknownReason.NOT_COLLECTED, "no scheduled scan has saved its results yet")
PARTLY = Unknown("web1", UnknownReason.INCOMPLETE, "could not check everything")


def test_servers_nothing_is_known_of_are_told_when_no_finding_is_kept(remediation):
    """CHK-04: no finding on a server that was never judged does not make it safe."""
    remediation.impacts.not_settled.return_value = [NEVER, PARTLY]
    with pytest.raises(RemediationError) as raised:
        remediation.impact("CVE-2000-0001")
    text = str(raised.value)
    assert "No registered server has" not in text
    assert text.endswith(
        "Not known for: mail1 (no scheduled scan has saved its results yet);"
        " web1 (could not check everything)"
    )


def test_an_impact_names_the_other_servers_it_may_affect(remediation):
    remediation.impacts.not_settled.return_value = [NEVER, PARTLY]
    impact = remediation.impact("CVE-2024-6387")
    # web1 is among the servers it affects already.
    assert impact.not_known == (NEVER,)
    assert format_impact(impact).splitlines()[-1] == (
        "Not known for: mail1 (no scheduled scan has saved its results yet)"
    )


def test_runbook_of_a_server_never_judged_does_not_say_it_is_not_affected(remediation):
    remediation.impacts.not_settled.return_value = [NEVER]
    with pytest.raises(RemediationError) as raised:
        remediation.runbooks_for("CVE-2024-6387", "mail1")
    assert "does not affect" not in str(raised.value)
    assert "Not known for: mail1" in str(raised.value)


def test_runbooks_of_every_affected_server_or_one(remediation, servers):
    assert [r.server for r in remediation.runbooks_for("CVE-2024-6387")] == ["db1", "web1"]
    [runbook] = remediation.runbooks_for("CVE-2024-6387", "web1")
    assert runbook.server == "web1"
    servers.get.assert_called_with("web1")


def test_runbook_of_an_unregistered_server_is_refused(remediation):
    with pytest.raises(ServerError):
        remediation.runbooks_for("CVE-2024-6387", "10.0.0.9")


def test_runbook_of_a_server_it_does_not_affect_is_refused(remediation):
    with pytest.raises(RemediationError, match="mail1"):
        remediation.runbooks_for("CVE-2024-6387", "mail1")


def test_summary_comes_from_the_record(remediation):
    [runbook] = remediation.runbooks_for("CVE-2024-6387", "web1")
    assert remediation.summary(runbook) == "Remote code execution in sshd"


def test_impact_text_names_servers_by_their_registered_names():
    text = format_impact(IMPACT)
    assert text.splitlines()[0] == (
        "CVE-2024-6387 (vulnerability): 2 server(s), a fixed version is available"
    )
    assert "Found by: DEBIAN-CVE-2024-6387" in text
    assert "- web1: Debian:12 openssh 1:9.2p1-2+deb12u2 -> 1:9.2p1-2+deb12u3" in text
    assert "services: ssh (running)" in text
    assert "unknown: restart (not collected): not read" in text
    assert ADDRESS not in text
