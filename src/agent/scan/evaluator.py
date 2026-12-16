from dataclasses import replace

from agent.advisories import AdvisoryMatcher
from agent.checks import Check, CheckError, CheckLanguage, CheckStore
from agent.ecosystems import distro_ecosystem
from agent.packages import Inventory
from agent.results import CheckResult, ServerReport, Status, Unknown, UnknownError, UnknownReason
from agent.scan.suppression_store import SuppressionStore
from agent.scan.suppression_target import SuppressionTarget
from agent.snapshots import Snapshot


class Evaluator:
    """Reaches verdicts from snapshots alone, without connecting to servers (CHK-06, AGT-03).

    Treating snapshots older than a limit as unknown waits for that limit to be decided (CHK-04).
    Suppressions in force when it judges hide what an administrator suppressed (AGT-04).
    """

    def __init__(
        self,
        matcher: AdvisoryMatcher,
        checks: CheckStore,
        language: CheckLanguage | None = None,
        suppressions: SuppressionStore | None = None,
    ) -> None:
        self.matcher = matcher
        self.checks = checks
        self._language = language
        self.suppressions = suppressions

    @property
    def language(self) -> CheckLanguage:
        if self._language is None:
            raise CheckError("The check language is not designed yet")
        return self._language

    def evaluate(self, snapshot: Snapshot) -> ServerReport:
        """Match the installed packages, and run the checks that are active on the server (SRV-04)."""
        report = self.matcher.match(snapshot.server, self._inventory(snapshot))
        active = self.checks.active_for(snapshot.server)
        results = tuple(self.run(check, snapshot) for check in active)
        report = replace(report, check_results=results, collected_at=snapshot.collected_at)
        return self._suppressed(report)

    def run(self, check: Check, snapshot: Snapshot) -> CheckResult:
        """Run one version of a check, active or not.

        A fact it cannot read, or a check that fails, makes it UNKNOWN (CHK-04), so one check
        never takes the rest of the report with it. Details never hold snapshot values.
        """
        try:
            return self.language.evaluate(check, snapshot)
        except UnknownError as error:
            unknown = error.unknown
        except CheckError as error:
            unknown = Unknown(check.name, UnknownReason.CHECK_FAILED, str(error))
        # A fault of the language. Its message may hold values, so only its type is kept.
        except Exception as error:  # noqa: BLE001 - one check must not end the report.
            unknown = Unknown(check.name, UnknownReason.CHECK_FAILED, type(error).__name__)
        return CheckResult(
            snapshot.server, check.name, Status.UNKNOWN, unknown=unknown, version=check.version
        )

    def _suppressed(self, report: ServerReport) -> ServerReport:
        """Leave out suppressed findings and vulnerable verdicts. Other verdicts stay visible."""
        if self.suppressions is None:
            return report
        hidden = {(s.target_kind, s.target) for s in self.suppressions.active_for(report.server)}
        if not hidden:
            return report
        return replace(
            report,
            findings=tuple(
                f
                for f in report.findings
                if (SuppressionTarget.ADVISORY, f.advisory_id) not in hidden
            ),
            check_results=tuple(
                r
                for r in report.check_results
                if r.status is not Status.VULNERABLE
                or (SuppressionTarget.CHECK, r.check) not in hidden
            ),
        )

    def _inventory(self, snapshot: Snapshot) -> Inventory:
        """Add an unknown if there is no vulnerability data for the distribution (CHK-04)."""
        inventory = snapshot.inventory
        if snapshot.system is None:
            return inventory
        try:
            distro_ecosystem(snapshot.system)
        except UnknownError as error:
            return Inventory(inventory.packages, (*inventory.unknowns, error.unknown))
        return inventory
