from dataclasses import replace

from agent.advisories import AdvisoryMatcher
from agent.checks import Check, CheckError, CheckLanguage, CheckStore
from agent.ecosystems import distro_ecosystem
from agent.packages import Inventory
from agent.results import CheckResult, ServerReport, Status, Unknown, UnknownError, UnknownReason
from agent.scan.exposure_reader import ExposureReader
from agent.snapshots import Snapshot


class Evaluator:
    """Reaches verdicts from snapshots alone, without connecting to servers (CHK-06, AGT-03).

    Snapshots do not expire with time: a scheduled scan collects a server again when it shows it
    may have changed since its snapshot (CHK-06).
    With `exposures`, each finding also tells whether what it is in runs on the server (#99).
    Suppressions do not change verdicts: they only keep results out of alerts (AGT-04).
    """

    def __init__(
        self,
        matcher: AdvisoryMatcher,
        checks: CheckStore,
        language: CheckLanguage | None = None,
        exposures: ExposureReader | None = None,
    ) -> None:
        self.matcher = matcher
        self.checks = checks
        self._language = language
        self.exposures = exposures

    @property
    def language(self) -> CheckLanguage:
        if self._language is None:
            raise CheckError("There is no check language to run checks with")
        return self._language

    def evaluate(self, snapshot: Snapshot) -> ServerReport:
        """Match the installed packages, and run the checks that are active on the server (SRV-04).

        One about vulnerabilities runs only if matching finds one of them. Otherwise the report
        does not mention it: where matching could not tell, the report is unknown for that
        reason already (CHK-03, CHK-04).
        """
        report = self.matcher.match(snapshot.server, self._inventory(snapshot))
        if self.exposures is not None:
            report = self.exposures.read(report, snapshot)
        active = self.checks.active_for(snapshot.server)
        if any(check.advisories for check in active):
            found = self.matcher.names(report.findings)
            active = [c for c in active if not c.advisories or found & set(c.advisories)]
        results = tuple(self.run(check, snapshot) for check in active)
        return replace(report, check_results=results, collected_at=snapshot.collected_at)

    def run(self, check: Check, snapshot: Snapshot) -> CheckResult:
        """Run one version of a check, active or not, whatever matching finds.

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

    def run_if_found(self, check: Check, snapshot: Snapshot) -> CheckResult:
        """Run a check by itself where `evaluate` would run it.

        Raises CheckError if it is about vulnerabilities and matching finds none of them on the
        server: its verdict would be of a setting that does not matter there (CHK-03).
        """
        applies, complete = self.applies(check, snapshot)
        if not applies:
            raise CheckError(
                f"{check.name} was not run. It is only for servers with"
                f" {' or '.join(check.advisories)}, and matching found none of it on"
                f" {snapshot.server}{'' if complete else ', but it could not check everything'}"
            )
        return self.run(check, snapshot)

    def applies(self, check: Check, snapshot: Snapshot) -> tuple[bool, bool]:
        """Whether `evaluate` would run a check on the server once it is active there, and whether
        matching could check everything to tell (CHK-03)."""
        if not check.advisories:
            return True, True
        report = self.matcher.match(snapshot.server, self._inventory(snapshot))
        found = self.matcher.names(report.findings)
        return bool(found & set(check.advisories)), not report.unknowns

    def _inventory(self, snapshot: Snapshot) -> Inventory:
        """Add an unknown if there is no vulnerability data for the distribution (CHK-04)."""
        inventory = snapshot.inventory
        if snapshot.system is None:
            return inventory
        try:
            distro_ecosystem(snapshot.system)
        except UnknownError as error:
            return replace(inventory, unknowns=(*inventory.unknowns, error.unknown))
        return inventory
