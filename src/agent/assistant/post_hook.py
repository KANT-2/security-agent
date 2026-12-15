from abc import ABC, abstractmethod

from agent.assistant.hook_model import HookModel
from agent.assistant.task_end import TaskEnd


class PostHook(ABC):
    """Runs when a task ends: with an answer, an activation request, a stop or a failure (#45).

    It records and checks, and never changes the verdicts (AGT-03). A required hook that raises
    fails the task after the other posthooks have run. An optional one that raises is skipped.
    """

    required: bool = False

    @abstractmethod
    async def after(self, end: TaskEnd, model: HookModel) -> None: ...
