from agent.assistant.failure_kind import FailureKind


class ModelFailureError(Exception):
    """The model refused or failed. Show the reason and let the user pick a model (MDL-04)."""

    def __init__(self, kind: FailureKind, reason: str) -> None:
        super().__init__(f"Model {kind}: {reason}")
        self.kind = kind
        self.reason = reason
