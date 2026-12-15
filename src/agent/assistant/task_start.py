from dataclasses import dataclass

from agent.models import ModelTask


@dataclass(frozen=True)
class TaskStart:
    """What a prehook knows about a task: one conversation turn, or one automatic job (#45).

    `input` is already redacted (SEC-04). It is empty when a turn is retried or resumed.
    """

    task: ModelTask
    thread_id: str
    model: str
    input: str = ""
