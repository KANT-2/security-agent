from agent.assistant.hook_model import HookModel
from agent.assistant.post_hook import PostHook
from agent.assistant.pre_decision import PreDecision
from agent.assistant.pre_hook import PreHook
from agent.assistant.task_end import TaskEnd
from agent.assistant.task_start import TaskStart


class TaskBudget(PreHook, PostHook):
    """Stops the runs of a job once they have used `limit` tokens between them (#78, AGT-05).

    The run that goes over the limit finishes; the ones after it are stopped before the model is
    called. Make one for each job, such as one round, and give it to the TaskAgent of that job.
    The limit is the caller's, such as VULN_AGENT_CLASSIFY_TOKENS for new vulnerabilities.

    Run the runs of one budget one after another. It is checked before a run and counted after
    it, so runs started together (such as with asyncio.gather) would all pass the check.
    """

    # A budget that cannot be checked does not let the run pass (the same rule as CHK-04).
    required = True

    def __init__(self, limit: int) -> None:
        if limit < 1:
            raise ValueError("The token limit must be at least 1")
        self.limit = limit
        self.used = 0

    async def before(self, start: TaskStart, model: HookModel) -> PreDecision:
        if self.used >= self.limit:
            return PreDecision(f"Token budget used: {self.used} of {self.limit}")
        return PreDecision()

    async def after(self, end: TaskEnd, model: HookModel) -> None:
        self.used += end.input_tokens + end.output_tokens
