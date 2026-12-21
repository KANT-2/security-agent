from abc import ABC, abstractmethod
from collections.abc import Iterable, Mapping

from agent.checks.check import Check
from agent.checks.check_error import CheckError
from agent.checks.check_example import CheckExample
from agent.probes import FactSpec
from agent.results import CheckResult, Status, UnknownError, UnknownReason
from agent.snapshots import Snapshot


class CheckLanguage(ABC):
    """A check is an expression over a snapshot. It cannot reach a server (CHK-03, CHK-06)."""

    @abstractmethod
    def validate(self, source: str, facts: Mapping[str, FactSpec]) -> None:
        """Raises CheckError if the source is not a valid check, or uses facts not in `facts` or
        compares them with values of another shape than their entries promise."""

    @abstractmethod
    def evaluate(self, check: Check, snapshot: Snapshot) -> CheckResult:
        """Reach a verdict from the snapshot alone. Always ends, and gives the same verdict for the
        same snapshot (AGT-03).

        Raises UnknownError if a fact it needs is not in the snapshot, with the reason from
        `snapshot.missing`, or NOT_COLLECTED if the fact was never collected (CHK-04). Raises
        CheckError if the check cannot run. Any other error is a fault of the language.
        """

    def verify(self, check: Check, examples: Iterable[CheckExample]) -> None:
        """Raise CheckError unless the check reaches the expected verdict on every example (AGT-04).

        There must be at least one vulnerable and one safe example.
        """
        examples = list(examples)
        if not {Status.VULNERABLE, Status.OK} <= {example.expected for example in examples}:
            raise CheckError("Give at least one vulnerable and one safe example")
        for number, example in enumerate(examples, start=1):
            try:
                status = self.evaluate(check, example.snapshot).status
            except UnknownError as error:
                lacks = error.unknown.reason is UnknownReason.NOT_COLLECTED
                said = f"it has no {error.unknown.subject}" if lacks else str(error)
                raise CheckError(f"Example {number} could not be checked: {said}") from None
            if status != example.expected:
                raise CheckError(f"Example {number} should be {example.expected}, not {status}")
