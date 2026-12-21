"""The hooks of each task (#45). Register a new hook here, under the tasks it runs for."""

from agent.assistant.post_hook import PostHook
from agent.assistant.pre_hook import PreHook
from agent.assistant.run_log_hook import RunLogHook
from agent.models import ModelTask

# The automatic jobs (AGT-05) need none here: they give their cost cap to the TaskAgent, one for
# each run (TaskBudget), and know which vulnerabilities are done before they ask.
PRE_HOOKS: dict[ModelTask, tuple[PreHook, ...]] = {}

# Every task is recorded: conversation turns and the runs of TaskAgent (#78).
POST_HOOKS: dict[ModelTask, tuple[PostHook, ...]] = {task: (RunLogHook(),) for task in ModelTask}
