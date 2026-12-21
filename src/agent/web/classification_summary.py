from pydantic import BaseModel, Field

from agent.assistant import AttemptKind, Triage
from agent.web.classification_status import ClassificationStatus


class ClassificationSummary(BaseModel):
    """Where one vulnerability stands in classification (AGT-05, #66).

    `category` is the list of its event: new, kev or malicious, or None when no kept event
    holds it. `servers` are the registered names it was found on, never an address (SEC-04).
    `triage` is the answer that stands, and `decided_by` the login of the administrator who set
    it. For one that needs a person, `failure` is the kind of the last failure and
    `failures_in_a_row` how many; for one unclassified, the kind of the last attempt. An error
    is named by its type only.
    """

    advisory_id: str
    category: str | None = None
    servers: list[str] = Field(default_factory=list)
    status: ClassificationStatus
    triage: Triage | None = None
    decided_by: str | None = None
    failure: AttemptKind | None = None
    error_type: str | None = None
    failures_in_a_row: int | None = None
    # An administrator's answer whose vulnerability data changed since it was set (12/18
    # decision 19), as the result message tells. False when the answer was set before the
    # data's fingerprint was kept, when the record is no longer in the vulnerability data, or
    # when no kept event holds the vulnerability (`category` None): the record is looked up
    # through the packages of the event that holds it.
    data_changed: bool = False
