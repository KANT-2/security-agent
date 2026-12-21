from dataclasses import dataclass

from agent.assistant.check_writing_outcome import CheckWritingOutcome


@dataclass(frozen=True)
class CheckWritingAttempt:
    """One run of the model that was to write a check for a vulnerability (AGT-05).

    `check` is the name and version of the draft for WRITTEN. `needs` are the names of the facts
    it proposed, for FACTS_MISSING: none if no probe can read what it would take. `reason` is the
    model's, kept for the record and never shown or sent to a model. `error_type` is the type of
    an ERROR alone, never its message.
    """

    advisory_id: str
    fingerprint: str
    outcome: CheckWritingOutcome
    check: tuple[str, int] | None = None
    needs: tuple[str, ...] = ()
    reason: str = ""
    error_type: str | None = None
    caused_by_request: bool = False

    @property
    def is_failure(self) -> bool:
        """Whether it counts towards a person having to look, as in the classification (#90): an
        error that is not the request's fault, such as a timeout, does not."""
        if self.outcome is CheckWritingOutcome.ERROR:
            return self.caused_by_request
        return self.outcome in (CheckWritingOutcome.INVALID, CheckWritingOutcome.REFUSAL)
