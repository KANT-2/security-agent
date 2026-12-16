from dataclasses import dataclass

from langchain_core.messages import BaseMessage


@dataclass(frozen=True)
class ClassificationRequest:
    """What to ask the model about one vulnerability.

    The messages hold the classification instructions and the vulnerability data only, never
    anything about the servers (#64, SEC-04). `fingerprint` is the SHA-256 of everything the
    model is shown, the messages and the ClassificationAnswer schema (#65). A new fingerprint
    means the question changed, so it is asked again.
    """

    advisory_id: str
    fingerprint: str
    messages: tuple[BaseMessage, ...]
