import json
import logging

from agent.assistant.hook_model import HookModel
from agent.assistant.post_hook import PostHook
from agent.assistant.safety_claims import SafetyClaims
from agent.assistant.task_end import TaskEnd

logger = logging.getLogger("agent.safety_claims")


class SafetyClaimHook(PostHook):
    """Records an answer that calls something safe that the turn's verdicts did not (AGT-02).

    The verdicts code made are shown under every answer whatever the text says (#157), and the
    answer has already reached the user, so nothing is changed: a warning goes to the
    `agent.safety_claims` logger with how many sentences were found. Never the sentences, which
    are the model's text (SEC-05). Only the verdicts of the turn itself are known here.
    """

    required = False

    async def after(self, end: TaskEnd, model: HookModel) -> None:
        if not end.answer or not end.reports:
            return
        if claims := SafetyClaims.of(end.reports).find(end.answer):
            record = {
                "task": end.start.task.value,
                "thread_id": end.start.thread_id,
                "model": end.start.model,
                "claims": len(claims),
            }
            logger.warning(json.dumps(record, ensure_ascii=False))
