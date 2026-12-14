from abc import ABC, abstractmethod

from agent.access import Target
from agent.checks.check import Check
from agent.results import CheckResult


class CheckLanguage(ABC):
    @abstractmethod
    def validate(self, source: str) -> None:
        """Raises CheckError if the source is not a valid check."""

    @abstractmethod
    async def evaluate(self, check: Check, target: Target) -> CheckResult:
        """Run a check using only PROBES. Raises UnknownError if a fact cannot be read."""
