from enum import StrEnum

from agent.models.reasoning_effort import ReasoningEffort


class ModelTask(StrEnum):
    """What a model call is for. It names the hooks and run logs of the call (#45), and gives
    the default effort of a call outside a conversation (docs/design/reasoning-effort.md).

    The effort changes only how much the chosen model reasons. It never picks another model
    (MDL-01, MDL-04).
    """

    # Answering the user and choosing tools. It has no default effort: the user picks one on the
    # screen with the model (MDL-01).
    CHAT = "chat"
    # Picking one of three fixed outcomes for a new vulnerability. Code decides the verdict (AGT-03).
    CLASSIFY = "classify"
    # Writing a check and its examples. The examples must all pass before it is saved (AGT-04).
    WRITE_CHECK = "write_check"
    # Explaining a verdict that code has already made (AGT-02).
    EXPLAIN = "explain"
    # Summarizing the start of a long conversation. Verdicts are not carried over (#51).
    SUMMARIZE = "summarize"

    @property
    def effort(self) -> ReasoningEffort | None:
        """None for CHAT, whose effort the user picks."""
        return {
            ModelTask.CHAT: None,
            ModelTask.CLASSIFY: ReasoningEffort.LOW,
            ModelTask.WRITE_CHECK: ReasoningEffort.HIGH,
            ModelTask.EXPLAIN: ReasoningEffort.MEDIUM,
            ModelTask.SUMMARIZE: ReasoningEffort.LOW,
        }[self]
