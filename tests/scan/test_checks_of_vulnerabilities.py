"""Checks that name vulnerabilities run only where matching finds one of them (CHK-03)."""

import asyncio
from datetime import UTC, datetime
from unittest.mock import create_autospec

import pytest

from agent.access import OperatingSystem
from agent.advisories import Advisory, AdvisoryMatcher, AdvisoryStore, AffectedRange
from agent.checks import Author, Check, CheckError, CheckLanguage, CheckStore
from agent.packages import Inventory, Package
from agent.results import CheckResult, Status, Unknown, UnknownReason
from agent.scan import Evaluator
from agent.snapshots import Snapshot

AT = datetime(2026, 12, 21, tzinfo=UTC)
DEBIAN = OperatingSystem("debian", "12", "Debian 12", "6.1.0")
AFFECTED, PATCHED = "1:9.2p1-2+deb12u2", "1:9.2p1-2+deb12u3"
GRACE = Check("login-grace", "s", Author.MODEL, 1, ("CVE-2024-6387", "CVE-2099-1"))
TELNET = Check("telnet", "s", Author.MODEL, 1)


@pytest.fixture
def evaluator(tmp_path):
    """Matching with real data of one record, and checks that call every server vulnerable."""

    async def records():
        fixed = (AffectedRange("0", PATCHED),)
        yield Advisory(
            "DEBIAN-CVE-2024-6387", "Debian:12", "openssh", fixed, aliases=("CVE-2024-6387",)
        )

    store = AdvisoryStore(tmp_path / "advisories.db")
    asyncio.run(store.replace("Debian:12", records(), AT))
    checks = create_autospec(CheckStore, instance=True)
    checks.active_for.return_value = [GRACE, TELNET]
    language = create_autospec(CheckLanguage, instance=True)
    language.evaluate.side_effect = lambda check, snapshot: CheckResult(
        snapshot.server, check.name, Status.VULNERABLE, version=check.version
    )
    return Evaluator(AdvisoryMatcher(store), checks, language)


def _snapshot(version, *unknowns):
    packages = (Package("Debian:12", "openssh", version),) if version else ()
    return Snapshot("web1", AT, DEBIAN, Inventory(packages, unknowns))


def _ran(evaluator, snapshot):
    return [result.check for result in evaluator.evaluate(snapshot).check_results]


def test_it_runs_where_the_vulnerability_is_found_by_an_alias(evaluator):
    """The record is DEBIAN-CVE-2024-6387; the check names the CVE."""
    assert _ran(evaluator, _snapshot(AFFECTED)) == ["login-grace", "telnet"]


@pytest.mark.parametrize("version", [PATCHED, None], ids=["patched", "not installed"])
def test_it_does_not_run_where_the_vulnerability_is_not_found(evaluator, version):
    """The check would call a patched server vulnerable: it does not see versions."""
    assert _ran(evaluator, _snapshot(version)) == ["telnet"]
    assert [c.args[0] for c in evaluator.language.evaluate.call_args_list] == [TELNET]


def test_it_is_left_out_of_a_server_that_could_not_be_matched_which_is_unknown(evaluator):
    """CHK-04: the server is not passed as safe, for the reason matching gives."""
    failed = Unknown("packages", UnknownReason.COLLECTION_FAILED)
    evaluator.checks.active_for.return_value = [GRACE]
    report = evaluator.evaluate(_snapshot(None, failed))
    assert (report.status, report.unknowns, report.check_results) == (
        Status.UNKNOWN,
        (failed,),
        (),
    )


def test_aliases_are_not_read_when_no_active_check_names_a_vulnerability(evaluator, monkeypatch):
    evaluator.checks.active_for.return_value = [TELNET]
    monkeypatch.setattr(evaluator.matcher, "names", None)
    assert _ran(evaluator, _snapshot(AFFECTED)) == ["telnet"]


def test_by_itself_it_runs_only_there_too_and_says_why_not(evaluator):
    assert evaluator.run_if_found(GRACE, _snapshot(AFFECTED)).status is Status.VULNERABLE
    assert evaluator.run_if_found(TELNET, _snapshot(PATCHED)).status is Status.VULNERABLE
    with pytest.raises(CheckError) as patched:
        evaluator.run_if_found(GRACE, _snapshot(PATCHED))
    assert str(patched.value) == (
        "login-grace was not run. It is only for servers with CVE-2024-6387 or CVE-2099-1, and"
        " matching found none of it on web1"
    )
    failed = Unknown("packages", UnknownReason.COLLECTION_FAILED)
    assert evaluator.applies(GRACE, _snapshot(AFFECTED)) == (True, True)
    assert evaluator.applies(GRACE, _snapshot(PATCHED)) == (False, True)
    assert evaluator.applies(GRACE, _snapshot(None, failed)) == (False, False)
    with pytest.raises(CheckError, match="could not check everything"):
        evaluator.run_if_found(GRACE, _snapshot(None, failed))
