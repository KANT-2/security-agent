from dataclasses import dataclass

from agent.assistant.classification_attempt import ClassificationAttempt


@dataclass(frozen=True)
class Unclassified:
    """A vulnerability the model did not classify, and why (#66). It gets no default answer.

    `attempt` is the latest failed attempt. `failures_in_a_row` counts the invalid replies,
    refusals and errors caused by the request in a row with this fingerprint, including this
    one. Other errors, such as of the connection or the key, are not counted: they are not the
    vulnerability's fault. So after one of them it is the count before it, 0 at first.
    """

    attempt: ClassificationAttempt
    failures_in_a_row: int
