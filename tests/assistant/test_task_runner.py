import asyncio
import inspect
import logging
from dataclasses import fields
from unittest.mock import create_autospec

import pytest

from agent.assistant.hook_error import HookError
from agent.assistant.hook_model import HookModel
from agent.assistant.post_hook import PostHook
from agent.assistant.pre_decision import PreDecision
from agent.assistant.pre_hook import PreHook
from agent.assistant.registry import POST_HOOKS, PRE_HOOKS
from agent.assistant.run_log_hook import RunLogHook
from agent.assistant.task_end import TaskEnd
from agent.assistant.task_outcome import TaskOutcome
from agent.assistant.task_runner import TaskRunner
from agent.assistant.task_start import TaskStart
from agent.models import ModelTask

START = TaskStart(ModelTask.CHAT, "t", "a:model", "Hi")


class Failing(PreHook):
    def __init__(self, required):
        self.required = required

    async def before(self, start, model):
        raise RuntimeError("secret-token")


class Recorder(PostHook):
    def __init__(self, required=False, error=None):
        self.required, self.error, self.ends = required, error, []

    async def after(self, end, model):
        self.ends.append(end)
        if self.error:
            raise self.error


def run(pre=(), post=(), work=None):
    calls = []

    async def default_work():
        calls.append("work")
        return "result"

    async def finish(result, error):
        return TaskEnd(START, TaskOutcome.FAILED if error else TaskOutcome.ANSWER)

    runner = TaskRunner(pre, post, create_autospec(HookModel, instance=True))
    return asyncio.run(runner.run(START, work or default_work, finish)), calls


def test_required_prehook_that_fails_stops_the_task():
    recorder = Recorder()
    (end, result), calls = run(pre=[Failing(required=True)], post=[recorder])
    assert (end.outcome, end.stop_reason, result) == (
        TaskOutcome.STOPPED,
        "Failing failed: RuntimeError",
        None,
    )
    assert calls == []
    assert recorder.ends == [end]


def test_optional_prehook_that_fails_is_skipped_without_its_message(caplog):
    (end, result), calls = run(pre=[Failing(required=False)])
    assert (end.outcome, result, calls) == (TaskOutcome.ANSWER, "result", ["work"])
    assert "RuntimeError" in caplog.text
    assert "secret-token" not in caplog.text


def test_prehooks_stop_at_the_first_stop():
    class Stop(PreHook):
        async def before(self, start, model):
            return PreDecision("over the cost cap")

    (end, _), calls = run(pre=[Stop(), Failing(required=True)])
    assert (end.stop_reason, calls) == ("over the cost cap", [])


def test_every_posthook_runs_even_after_one_fails(caplog):
    optional, last = Recorder(error=RuntimeError("secret-token")), Recorder()
    (end, result), _ = run(post=[optional, last])
    assert result == "result"
    assert last.ends == [end]
    assert "secret-token" not in caplog.text


def test_required_posthook_that_fails_fails_the_task():
    required, last = Recorder(required=True, error=ValueError("bad")), Recorder()
    with pytest.raises(HookError, match="Recorder: ValueError"):
        run(post=[required, last])
    assert len(last.ends) == 1


def test_work_error_is_raised_after_the_posthooks():
    recorder = Recorder()

    async def work():
        raise TimeoutError("slow")

    with pytest.raises(TimeoutError):
        run(post=[recorder], work=work)
    assert [end.outcome for end in recorder.ends] == [TaskOutcome.FAILED]


def test_hooks_get_nothing_that_can_change_the_system():
    """AGT-04, SEC-06: a hook sees the task and the model, and no store or tool."""
    for method, first in ((PreHook.before, TaskStart), (PostHook.after, TaskEnd)):
        assert [p.annotation for p in inspect.signature(method).parameters.values()][1:] == [
            first,
            HookModel,
        ]
    for data in (TaskStart, TaskEnd):
        assert not [f.name for f in fields(data) if "Store" in str(f.type)]
    for hook in (*sum(PRE_HOOKS.values(), ()), *sum(POST_HOOKS.values(), ())):
        assert list(inspect.signature(type(hook)).parameters) == []


def test_run_log_never_logs_at_warning(caplog):
    caplog.set_level(logging.INFO)
    [hook] = [hook for hook in POST_HOOKS[ModelTask.CHAT] if isinstance(hook, RunLogHook)]
    asyncio.run(hook.after(TaskEnd(START, TaskOutcome.ANSWER), None))
    [record] = caplog.records
    assert (record.name, record.levelno) == ("agent.runs", logging.INFO)
