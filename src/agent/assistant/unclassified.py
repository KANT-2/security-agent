from dataclasses import dataclass

from agent.assistant.classification_attempt import ClassificationAttempt


@dataclass(frozen=True)
class Unclassified:
    """A vulnerability the model did not classify, and why (#66). It gets no default answer.

    `attempt` is the latest failed attempt. `failures_in_a_row` counts the invalid replies and
    refusals in a row with this fingerprint, including this one. Errors are not counted: they
    are not the vulnerability's fault. So after an error it is the count before it, 0 at first.
    """

    attempt: ClassificationAttempt
    failures_in_a_row: int
