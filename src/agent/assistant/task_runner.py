import logging
from collections.abc import Awaitable, Callable, Sequence
from typing import TypeVar

from agent.assistant.hook_error import HookError
from agent.assistant.hook_model import HookModel
from agent.assistant.post_hook import PostHook
from agent.assistant.pre_hook import PreHook
from agent.assistant.task_end import TaskEnd
from agent.assistant.task_outcome import TaskOutcome
from agent.assistant.task_start import TaskStart

logger = logging.getLogger(__name__)
R = TypeVar("R")


class TaskRunner:
    """Runs a task between its prehooks and posthooks (#45).

    Middleware cannot do this: `after_agent` does not run when the graph stops for an activation
    request or raises. Here the posthooks run however the task ends.
    """

    def __init__(
        self, pre_hooks: Sequence[PreHook], post_hooks: Sequence[PostHook], model: HookModel
    ) -> None:
        self._pre_hooks = tuple(pre_hooks)
        self._post_hooks = tuple(post_hooks)
        self._model = model

    async def run(
        self,
        start: TaskStart,
        work: Callable[[], Awaitable[R]],
        finish: Callable[[R | None, Exception | None], Awaitable[TaskEnd]],
    ) -> tuple[TaskEnd, R | None]:
        """Run `work` unless a prehook stops it. `finish` describes how it ended.

        Errors from `work` are raised again after the posthooks have run.
        """
        if reason := await self._stop_reason(start):
            end = TaskEnd(start, TaskOutcome.STOPPED, stop_reason=reason)
            await self._after(end)
            return end, None
        try:
            result = await work()
        except Exception as error:
            await self._after(await finish(None, error))
            raise
        end = await finish(result, None)
        await self._after(end)
        return end, result

    async def _stop_reason(self, start: TaskStart) -> str:
        for hook in self._pre_hooks:
            name = type(hook).__name__
            try:
                decision = await hook.before(start, self._model)
            except Exception as error:  # noqa: BLE001 - a hook must not end the task unchecked.
                if hook.required:
                    return f"{name} failed: {type(error).__name__}"
                _skip(name, error)
                continue
            if decision.stops:
                return decision.stop_reason
        return ""

    async def _after(self, end: TaskEnd) -> None:
        failed = []
        for hook in self._post_hooks:
            name = type(hook).__name__
            try:
                await hook.after(end, self._model)
            except Exception as error:  # noqa: BLE001 - every posthook runs.
                if hook.required:
                    failed.append(f"{name}: {type(error).__name__}")
                else:
                    _skip(name, error)
        if failed:
            raise HookError(f"Required posthooks failed: {', '.join(failed)}")


def _skip(name: str, error: Exception) -> None:
    # Only the type: the message may hold a secret.
    logger.warning("Skipped optional hook %s after %s", name, type(error).__name__)
