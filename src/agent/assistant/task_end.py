from dataclasses import dataclass

from agent.assistant.failure_kind import FailureKind
from agent.assistant.task_outcome import TaskOutcome
from agent.assistant.task_start import TaskStart
from agent.results import ServerReport


@dataclass(frozen=True)
class TaskEnd:
    """What a posthook knows about a task that ended, however it ended (#45).

    `tools` are the tools the model asked for, in order, including ones that were rejected or
    never ran, such as a call in a reply that ended a task run (#142).
    `reports` are the verdicts the tools produced, made by code, never by the model (AGT-03).
    `answer` is the text of a conversation's answer, for checks such as `SafetyClaimHook`. It is
    the model's own text: a hook must not log it (SEC-05).
    `failure` is set when the model refused or failed; `error` is the type name of any other
    error. The error message is never kept, as it may hold a secret.
    """

    start: TaskStart
    outcome: TaskOutcome
    tools: tuple[str, ...] = ()
    reports: tuple[ServerReport, ...] = ()
    input_tokens: int = 0
    output_tokens: int = 0
    stop_reason: str = ""
    failure: FailureKind | None = None
    error: str = ""
    answer: str = ""
