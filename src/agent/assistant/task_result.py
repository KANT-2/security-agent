from dataclasses import dataclass

from pydantic import BaseModel

from agent.assistant.task_error_cause import TaskErrorCause
from agent.assistant.task_result_kind import TaskResultKind


@dataclass(frozen=True)
class TaskResult:
    """The result of one run of a task (#78).

    `answer` is set only for ANSWER, checked against the task's answer model. `detail` says why
    the others ended: the provider's reason for REFUSAL, the error's type name for ERROR (never
    its message, which may hold a secret), what the model gave for INVALID (its text, then all
    its tool calls as JSON), and the stop reason for STOPPED.

    `cause` is set for ERROR when it is known where the error came from; a failed hook has none.
    `input_tokens` and `output_tokens` are what the run used, as its run log has them. A failed
    call whose reply never came back, such as a refusal, counts none.
    """

    kind: TaskResultKind
    answer: BaseModel | None = None
    detail: str = ""
    cause: TaskErrorCause | None = None
    input_tokens: int = 0
    output_tokens: int = 0
