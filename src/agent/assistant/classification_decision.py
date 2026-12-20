from dataclasses import dataclass
from datetime import datetime

from agent.assistant.triage import Triage


@dataclass(frozen=True)
class ClassificationDecision:
    """An answer an approved administrator set for one vulnerability (#65, #64).

    It stands over every answer of a model, whatever the fingerprint, until the administrator
    asks for the vulnerability to be asked again (proposal, after the 12/16 decision on #90).
    Code still answers a MAL- record (AGT-05). `actor` is the administrator's login, for the
    result message; `actor_id` is who it was. The note an administrator may write is kept in
    the table but is not a field: nothing that reads a decision can pass it on, to the result
    message, to check writing or to a model (#67 design).

    `data_fingerprint` is the SHA-256 of the vulnerability data the answer was set on, if the
    record was found then (ClassificationRequest.data_fingerprint). The result message tells
    when the data has changed since (2026-12-20, classification-admin-api.md).
    """

    advisory_id: str
    triage: Triage
    actor_id: int
    actor: str
    at: datetime
    data_fingerprint: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "triage", Triage(self.triage))
