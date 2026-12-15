from typing import Any

from langchain.agents import create_agent
from langchain_core.runnables import RunnableConfig
from langchain_core.tools import BaseTool
from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.types import Command

from agent.assistant.model_failure_middleware import ModelFailureMiddleware
from agent.assistant.prompt_builder import PromptBuilder
from agent.assistant.reasoning_effort_middleware import ReasoningEffortMiddleware
from agent.assistant.redaction_middleware import RedactionMiddleware
from agent.assistant.redactor import Redactor
from agent.assistant.reply import Reply
from agent.assistant.system_prompt_middleware import SystemPromptMiddleware
from agent.models import ModelTask, create_model, effort_settings


class Assistant:
    """Conversations with the model the user picked. There is no default model (MDL-01).

    To continue a conversation with another model, create an Assistant with the same checkpointer.
    Every method raises ModelFailureError if the model refuses or fails.
    """

    def __init__(
        self,
        model: str,
        tools: list[BaseTool],
        redactor: Redactor,
        checkpointer: BaseCheckpointSaver[Any],
    ) -> None:
        chat_model = create_model(model)
        self._agent = create_agent(
            chat_model,
            tools,
            # Redaction runs right after the prompt is built, so nothing after it sees an address
            # (SEC-04).
            middleware=[
                SystemPromptMiddleware(PromptBuilder(tools)),
                RedactionMiddleware(redactor),
                ReasoningEffortMiddleware(effort_settings(model, chat_model, ModelTask.CHAT)),
                ModelFailureMiddleware(),
            ],
            checkpointer=checkpointer,
        )

    async def ask(self, thread_id: str, message: str) -> Reply:
        return await self._run(thread_id, {"messages": [("user", message)]})

    async def retry(self, thread_id: str) -> Reply:
        """Answer the last message again after a failure, usually with another model."""
        return await self._run(thread_id, None)

    async def resume(self, thread_id: str) -> Reply:
        """Continue after the administrator has decided on the activation requests (SRV-04).

        Every pending request is answered at once. The answer carries no decision: the tool reads
        it from the store.
        """
        config = self._config(thread_id)
        state = await self._agent.aget_state(config)
        answers = {pending.id: True for pending in state.interrupts}
        return await self._run(thread_id, Command(resume=answers))

    async def _run(self, thread_id: str, value: Any) -> Reply:
        result = await self._agent.ainvoke(value, self._config(thread_id))
        if interrupts := result.get("__interrupt__"):
            return Reply(activation_requests=tuple(pending.value for pending in interrupts))
        return Reply(result["messages"][-1].text)

    @staticmethod
    def _config(thread_id: str) -> RunnableConfig:
        return {"configurable": {"thread_id": thread_id}}
