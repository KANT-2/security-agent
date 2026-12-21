from datetime import UTC, datetime
from unittest.mock import create_autospec

import pytest

from agent.access import OperatingSystem
from agent.checks import Author, Check, CheckError, InterpretedLanguage, Interpreter
from agent.packages import Inventory, Package
from agent.probes import FactCatalog
from agent.results import (
    CheckResult,
    Finding,
    FixStatus,
    ServerReport,
    Status,
    Unknown,
    UnknownError,
    UnknownReason,
)
from agent.scan import Evaluator, build_alert
from agent.snapshots import Snapshot

COLLECTED_AT = datetime(2026, 12, 15, 3, 0, tzinfo=UTC)

CHECK = Check("ports", "source", Author.MODEL, version=3)
DEBIAN = OperatingSystem("debian", "12", "Debian 12", "6.1.0")


def reasons(report):
    return [unknown.reason for unknown in report.unknowns]


def test_distribution_without_data_is_unknown_but_libraries_are_matched(evaluator):
    arch = OperatingSystem("arch", "", "Arch Linux", "6.12.1")
    requests = Package("PyPI", "requests", "2.19.0", "/srv/app")
    report = evaluator.evaluate(
        Snapshot("web1", COLLECTED_AT, arch, inventory=Inventory((requests,)))
    )
    assert reasons(report) == [UnknownReason.NO_ADVISORY_DATA]
    [(_, inventory)] = [call.args for call in evaluator.matcher.match.call_args_list]
    assert inventory.packages == (requests,)


def test_unreachable_server_keeps_only_its_own_unknown(evaluator):
    failed = Unknown("web1", UnknownReason.HOST_KEY_MISMATCH)
    report = evaluator.evaluate(
        Snapshot("web1", COLLECTED_AT, inventory=Inventory(unknowns=(failed,)))
    )
    assert reasons(report) == [UnknownReason.HOST_KEY_MISMATCH]


def test_active_checks_are_judged_on_the_snapshot(evaluator):
    snapshot = Snapshot("web1", COLLECTED_AT, DEBIAN)
    verdict = CheckResult("web1", "ports", Status.OK, version=3)
    evaluator.checks.active_for.return_value = [CHECK]
    evaluator.language.evaluate.return_value = verdict

    report = evaluator.evaluate(snapshot)

    evaluator.checks.active_for.assert_called_once_with("web1")
    evaluator.language.evaluate.assert_called_once_with(CHECK, snapshot)
    assert (report.check_results, report.collected_at) == ((verdict,), COLLECTED_AT)


def test_check_that_misses_a_fact_is_unknown(evaluator):
    error = UnknownError("sshd.password_authentication", UnknownReason.ROOT_REQUIRED)
    evaluator.language.evaluate.side_effect = error
    result = evaluator.run(CHECK, Snapshot("web1", COLLECTED_AT, DEBIAN))
    assert (result.status, result.unknown, result.version) == (Status.UNKNOWN, error.unknown, 3)


def test_checks_cannot_run_without_a_language(evaluator):
    without = Evaluator(evaluator.matcher, evaluator.checks)
    with pytest.raises(CheckError, match="no check language"):
        without.language.validate("source", {})
    result = without.run(CHECK, Snapshot("web1", COLLECTED_AT, DEBIAN))
    assert (result.status, result.unknown.reason) == (Status.UNKNOWN, UnknownReason.CHECK_FAILED)
    assert result.unknown.detail == "There is no check language to run checks with"


def test_without_the_interpreter_only_checks_are_unknown(evaluator, tmp_path):
    """CHK-03, AGT-03: matching goes on, and nothing the checks look at becomes OK."""
    catalog = create_autospec(FactCatalog, instance=True)
    catalog.all.return_value = []
    language = InterpretedLanguage(Interpreter(tmp_path / "none"), catalog)
    without = Evaluator(evaluator.matcher, evaluator.checks, language)
    evaluator.checks.active_for.return_value = [CHECK]
    matched = ServerReport("web1", unknowns=(Unknown("openssl", UnknownReason.NO_ADVISORY_DATA),))
    evaluator.matcher.match.side_effect = None
    evaluator.matcher.match.return_value = matched

    report = without.evaluate(Snapshot("web1", COLLECTED_AT, DEBIAN))

    [result] = report.check_results
    assert (result.status, result.unknown.reason) == (Status.UNKNOWN, UnknownReason.CHECK_FAILED)
    assert "not built" in result.unknown.detail
    assert report.unknowns == matched.unknowns


def test_failing_check_does_not_take_the_report_with_it(evaluator):
    """CHK-04: it is UNKNOWN, and its error message, which may hold values, is not kept."""
    other = Check("banner", "source", Author.ADMIN)
    verdict = CheckResult("web1", "banner", Status.VULNERABLE)
    evaluator.checks.active_for.return_value = [CHECK, other]
    evaluator.language.evaluate.side_effect = lambda check, snapshot: (
        verdict if check is other else _raise(TypeError("'hunter2' < 3"))
    )

    report = evaluator.evaluate(Snapshot("web1", COLLECTED_AT, DEBIAN))

    failed, judged = report.check_results
    assert (failed.status, failed.unknown.detail, failed.version) == (
        Status.UNKNOWN,
        "TypeError",
        3,
    )
    assert judged == verdict


def test_ok_from_a_model_check_keeps_the_vulnerable_packages(evaluator):
    """A model check that finds the server OK leaves the advisory matches in the report and alert."""
    openssh = Package("Debian:12", "openssh-server", "1:9.2p1-2")
    finding = Finding(
        "web1",
        "CVE-2024-6387",
        "Debian:12",
        "openssh-server",
        "1:9.2p1-2",
        FixStatus.AVAILABLE,
        "1:9.2p1-2+deb12u3",
    )
    evaluator.matcher.match.side_effect = lambda server, found: ServerReport(
        server, findings=(finding,), unknowns=found.unknowns
    )
    model = Check("openssh-is-fine", "source", Author.MODEL, version=1)
    evaluator.checks.active_for.return_value = [model]
    evaluator.language.evaluate.return_value = CheckResult("web1", model.name, Status.OK)

    report = evaluator.evaluate(Snapshot("web1", COLLECTED_AT, DEBIAN, Inventory((openssh,))))

    assert report.findings == (finding,)
    assert report.status is Status.VULNERABLE
    alert = build_alert([report])
    assert "New vulnerabilities: 1 server" in alert.title
    assert "CVE-2024-6387" in alert.body


def _raise(error):
    raise error
