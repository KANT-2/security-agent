from typing import Any

from langchain.agents import create_agent
from langchain_core.runnables import RunnableConfig
from langchain_core.tools import BaseTool
from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.types import Command

from agent.assistant.model_failure_middleware import ModelFailureMiddleware
from agent.assistant.redaction_middleware import RedactionMiddleware
from agent.assistant.redactor import Redactor
from agent.assistant.reply import Reply
from agent.assistant.system_prompt import SYSTEM_PROMPT
from agent.models import create_model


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
        self._agent = create_agent(
            create_model(model),
            tools,
            system_prompt=SYSTEM_PROMPT,
            middleware=[RedactionMiddleware(redactor), ModelFailureMiddleware()],
            checkpointer=checkpointer,
        )

    async def ask(self, thread_id: str, message: str) -> Reply:
        return await self._run(thread_id, {"messages": [("user", message)]})

    async def retry(self, thread_id: str) -> Reply:
        """Answer the last message again after a failure, usually with another model."""
        return await self._run(thread_id, None)

    async def resume(self, thread_id: str) -> Reply:
        """Continue after the administrator has decided on an approval request."""
        return await self._run(thread_id, Command(resume=True))

    async def _run(self, thread_id: str, value: Any) -> Reply:
        config: RunnableConfig = {"configurable": {"thread_id": thread_id}}
        result = await self._agent.ainvoke(value, config)
        if interrupts := result.get("__interrupt__"):
            return Reply(approval_request=interrupts[0].value)
        return Reply(result["messages"][-1].text)
