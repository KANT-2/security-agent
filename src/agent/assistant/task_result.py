from dataclasses import dataclass

from pydantic import BaseModel

from agent.assistant.task_result_kind import TaskResultKind


@dataclass(frozen=True)
class TaskResult:
    """The result of one run of a task (#78).

    `answer` is set only for ANSWER, checked against the task's answer model. `detail` says why
    the others ended: the provider's reason for REFUSAL, the error's type name for ERROR (never
    its message, which may hold a secret), the text the model gave for INVALID, and the stop
    reason for STOPPED.
    """

    kind: TaskResultKind
    answer: BaseModel | None = None
    detail: str = ""
