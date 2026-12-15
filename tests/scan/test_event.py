from unittest.mock import create_autospec

import pytest

from agent.advisories import Advisory, AdvisoryStore
from agent.results import Finding, FixStatus, ServerReport, Unknown, UnknownReason
from agent.scan import Event, EventKind

NGINX = Advisory("CVE-2026-0001", "Debian:12", "nginx", summary="Mail module")
NGINX_OLD = Advisory("CVE-2020-0009", "Debian:12", "nginx", summary="Fixed long ago")
OPENSSL = Advisory("CVE-2026-0002", "Debian:12", "openssl", summary="Buffer overflow")


def finding(server, advisory, version="1.0"):
    return Finding(
        server, advisory.id, advisory.ecosystem, advisory.package, version, FixStatus.AVAILABLE
    )


@pytest.fixture
def store():
    """Vulnerability data with two advisories for nginx and one for openssl."""
    stored = {("Debian:12", "nginx"): [NGINX_OLD, NGINX], ("Debian:12", "openssl"): [OPENSSL]}
    store = create_autospec(AdvisoryStore, instance=True)
    store.find.side_effect = lambda ecosystem, package: stored.get((ecosystem, package), [])
    return store


def test_an_event_lists_each_vulnerability_of_the_new_findings_once(store):
    reports = [
        ServerReport("web1", findings=(finding("web1", NGINX),)),
        ServerReport("db1", findings=(finding("db1", NGINX), finding("db1", OPENSSL))),
    ]
    event = Event.from_reports(EventKind.ADVISORIES_CHANGED, reports, store)
    assert event == Event(EventKind.ADVISORIES_CHANGED, (NGINX, OPENSSL), ("web1", "db1"))


def test_an_event_holds_only_vulnerabilities_that_code_matched(store):
    """AGT-03: another advisory of the same package has no finding, so it is not in the event."""
    reports = [ServerReport("web1", findings=(finding("web1", NGINX),))]
    event = Event.from_reports(EventKind.SCHEDULED_COLLECTION, reports, store)
    assert event.advisories == (NGINX,)


def test_a_server_without_new_findings_is_not_in_the_event(store):
    unknown = Unknown("packages", UnknownReason.NOT_COLLECTED)
    reports = [
        ServerReport("web1", findings=(finding("web1", OPENSSL),)),
        ServerReport("db1", unknowns=(unknown,)),
    ]
    event = Event.from_reports(EventKind.SERVER_CHANGED, reports, store)
    assert event.servers == ("web1",)


def test_a_finding_whose_advisory_is_gone_is_left_out(store):
    withdrawn = Advisory("CVE-2026-0404", "Debian:12", "curl")
    reports = [ServerReport("web1", findings=(finding("web1", withdrawn),))]
    event = Event.from_reports(EventKind.ADVISORIES_CHANGED, reports, store)
    assert (event.advisories, event.servers) == ((), ("web1",))
