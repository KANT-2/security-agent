from enum import StrEnum

from agent.models.reasoning_effort import ReasoningEffort


class ModelTask(StrEnum):
    """What a model call outside a conversation is for. Each task has a default effort
    (docs/design/reasoning-effort.md). In a conversation the user picks the effort (MDL-01).

    The effort changes only how much the chosen model reasons. It never picks another model
    (MDL-01, MDL-04).
    """

    # Picking one of three fixed outcomes for a new vulnerability. Code decides the verdict (AGT-03).
    CLASSIFY = "classify"
    # Writing a check and its examples. The examples must all pass before it is saved (AGT-04).
    WRITE_CHECK = "write_check"
    # Explaining a verdict that code has already made (AGT-02).
    EXPLAIN = "explain"

    @property
    def effort(self) -> ReasoningEffort:
        return {
            ModelTask.CLASSIFY: ReasoningEffort.LOW,
            ModelTask.WRITE_CHECK: ReasoningEffort.HIGH,
            ModelTask.EXPLAIN: ReasoningEffort.MEDIUM,
        }[self]
