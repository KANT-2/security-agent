from abc import ABC, abstractmethod

from agent.assistant.hook_model import HookModel
from agent.assistant.pre_decision import PreDecision
from agent.assistant.task_start import TaskStart


class PreHook(ABC):
    """Runs before a task starts, and may stop it (#45). It may call the model or run checks.

    A required hook that raises stops the task: what could not be checked does not pass (the same
    rule as CHK-04). An optional one that raises is skipped. A hook gets only what is passed here,
    so it has no way to activate checks, change facts or grant root access (AGT-04, SEC-06).
    """

    required: bool = True

    @abstractmethod
    async def before(self, start: TaskStart, model: HookModel) -> PreDecision: ...
