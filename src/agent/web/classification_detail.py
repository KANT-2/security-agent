from pydantic import Field

from agent.web.attempt_summary import AttemptSummary
from agent.web.classification_summary import ClassificationSummary
from agent.web.decision_summary import DecisionSummary


class ClassificationDetail(ClassificationSummary):
    """One vulnerability: where it stands, the answer an administrator set, and every attempt
    since it was last asked again, oldest first (classification-admin-api.md)."""

    decision: DecisionSummary | None = None
    attempts: list[AttemptSummary] = Field(default_factory=list)
