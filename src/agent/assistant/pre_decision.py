from dataclasses import dataclass


@dataclass(frozen=True)
class PreDecision:
    """A prehook's answer. With a stop reason, the task stops before the model is called."""

    stop_reason: str = ""

    @property
    def stops(self) -> bool:
        return bool(self.stop_reason)
