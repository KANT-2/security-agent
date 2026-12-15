from dataclasses import dataclass

from agent.assistant.triage import Triage


@dataclass(frozen=True)
class Classification:
    """How the model sorted one vulnerability. It adds work and never removes a finding (AGT-04).

    `fingerprint` identifies what the model was shown, so a changed advisory is sorted again.
    """

    advisory_id: str
    triage: Triage
    reason: str = ""
    fingerprint: str = ""
