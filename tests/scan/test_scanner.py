import asyncio
from unittest.mock import create_autospec

import pytest

from agent.access import OperatingSystem
from agent.advisories import AdvisoryError
from agent.checks import Author, Check, CheckError
from agent.packages import COLLECTORS, Inventory, Package, PackageCollector
from agent.results import CheckResult, Status, Unknown, UnknownError, UnknownReason
from agent.scan import ApprovalRequiredError, Scanner
from agent.servers import ServerError

MODEL_CHECK = Check("ports", "source", Author.MODEL)
ADMIN_CHECK = Check("ports", "source", Author.ADMIN)


@pytest.fixture
def collect(monkeypatch):
    """The only package collector. Set `return_value` or `side_effect`."""
    collector = create_autospec(PackageCollector, instance=True)
    collector.supports.return_value = True
    collector.collect.return_value = Inventory()
    monkeypatch.setattr("agent.packages.registry.COLLECTORS", {"fake": collector})
    return collector.collect


def reasons(report):
    return [unknown.reason for unknown in report.unknowns]


def test_unknown_server_is_rejected_before_any_connection(scanner, open_session):
    with pytest.raises(ServerError, match="10.0.0.1"):
        asyncio.run(scanner.scan(["web1", "10.0.0.1"]))
    with pytest.raises(ServerError, match="10.0.0.1"):
        asyncio.run(scanner.run_check(ADMIN_CHECK, "10.0.0.1"))
    open_session.assert_not_called()


def test_packages_are_matched_after_updating_their_ecosystems(scanner, system, collect):
    openssh = Package("Debian:12", "openssh", "1:9.2p1-2+deb12u2")
    requests = Package("PyPI", "requests", "2.19.0", "/srv/app")
    skipped = Unknown("/home", UnknownReason.INCOMPLETE)
    collect.return_value = Inventory((openssh, requests), (skipped,))

    reports = asyncio.run(scanner.scan(["web1", "db1"]))

    scanner.updater.update.assert_awaited_once_with({"Debian:12", "PyPI"})
    assert [report.server for report in reports] == ["web1", "db1"]
    scanner.matcher.match.assert_called_with("db1", Inventory((openssh, requests), (skipped,)))


def test_failures_are_reported_as_unknown(scanner, system, collect):
    collect.side_effect = UnknownError("packages", UnknownReason.PERMISSION_DENIED)
    scanner.updater.update.side_effect = AdvisoryError("download failed")
    [report] = asyncio.run(scanner.scan(["web1"]))
    assert reasons(report) == [UnknownReason.PERMISSION_DENIED, UnknownReason.ADVISORIES_OUTDATED]

    scanner.updater.update.side_effect = None
    system.side_effect = UnknownError("web1", UnknownReason.HOST_KEY_MISMATCH)
    [report] = asyncio.run(scanner.scan(["web1"]))
    assert reasons(report) == [UnknownReason.HOST_KEY_MISMATCH]


def test_distribution_without_data_is_unknown_but_libraries_are_scanned(scanner, system, collect):
    system.return_value = OperatingSystem("arch", "", "Arch Linux", "6.12.1")
    [report] = asyncio.run(scanner.scan(["web1"]))
    assert reasons(report) == [UnknownReason.NO_ADVISORY_DATA]
    collect.assert_awaited_once()


def test_model_check_needs_approval_before_any_connection(scanner, open_session):
    with pytest.raises(ApprovalRequiredError) as error:
        asyncio.run(scanner.run_check(MODEL_CHECK, "web1"))
    assert (error.value.check, error.value.server) == (MODEL_CHECK, "web1")
    open_session.assert_not_called()

    result = CheckResult("web1", "ports", Status.OK)
    scanner.language.evaluate.return_value = result
    assert asyncio.run(scanner.run_check(ADMIN_CHECK, "web1")) == result
    scanner.approvals.is_approved.side_effect = lambda server: server.name == "web1"
    assert asyncio.run(scanner.run_check(MODEL_CHECK, "web1")) == result
    with pytest.raises(ApprovalRequiredError):
        asyncio.run(scanner.run_check(MODEL_CHECK, "db1"))


def test_check_that_cannot_read_is_unknown(scanner):
    error = UnknownError("/etc/ssh/sshd_config", UnknownReason.ROOT_REQUIRED)
    scanner.language.evaluate.side_effect = error
    result = asyncio.run(scanner.run_check(ADMIN_CHECK, "web1"))
    assert (result.status, result.unknown) == (Status.UNKNOWN, error.unknown)


def test_checks_cannot_run_without_a_language(scanner):
    parts = (scanner.servers, scanner.approvals, scanner.grants, scanner.updater, scanner.matcher)
    with pytest.raises(CheckError, match="not designed"):
        asyncio.run(Scanner(*parts).run_check(ADMIN_CHECK, "web1"))


def test_every_distribution_collector_has_an_ecosystem():
    from agent.ecosystems import distro_ecosystem

    for distro_id in {i for collector in COLLECTORS.values() for i in collector.distro_ids}:
        assert distro_ecosystem(OperatingSystem(distro_id, "1", distro_id, "6.1"))
