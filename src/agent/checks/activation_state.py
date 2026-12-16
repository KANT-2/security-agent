from enum import StrEnum


class ActivationState(StrEnum):
    """Whether a version takes part in scheduled verdicts (SRV-04).

    "All servers" is not a state: it means the servers registered when it was chosen, each stored
    on its own, so a server registered later is not included without the administrator (#38).
    """

    DRAFT = "draft"
    ACTIVE = "active"
    DISMISSED = "dismissed"
