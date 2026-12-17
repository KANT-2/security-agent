from dataclasses import dataclass

from langchain_core.messages import BaseMessage


@dataclass(frozen=True)
class ClassificationRequest:
    """What to ask the model about one vulnerability.

    The messages hold the classification instructions and the vulnerability data only, never
    anything about the servers (#64, SEC-04). `fingerprint` is the SHA-256 of everything the
    model is shown, the messages and the ClassificationAnswer schema (#65). A new fingerprint
    means the question changed, so it is asked again.

    A round asks lower groups first, such as new vulnerabilities before those that are only in
    KEV (12/16, #49). The group is not shown to the model, so it is not in the fingerprint.
    """

    advisory_id: str
    fingerprint: str
    messages: tuple[BaseMessage, ...]
    group: int = 0
