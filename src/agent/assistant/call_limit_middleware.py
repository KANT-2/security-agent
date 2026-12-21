from typing import Any

from langchain.agents.middleware import AgentMiddleware, AgentState, hook_config
from langchain_core.messages import AIMessage
from langgraph.runtime import Runtime


class CallLimitMiddleware(AgentMiddleware):
    """Ends a task run before the model is called more than `most` times (AGT-05, 2026-12-21).

    A model whose tool calls keep being rejected would otherwise go on for as long as LangGraph
    lets it, thousands of calls, and a token budget is only looked at between runs.
    """

    def __init__(self, most: int) -> None:
        super().__init__()
        self._most = most

    @hook_config(can_jump_to=["end"])
    def before_model(self, state: AgentState, runtime: Runtime[Any]) -> dict[str, Any] | None:
        calls = sum(isinstance(message, AIMessage) for message in state["messages"])
        return {"jump_to": "end"} if calls >= self._most else None

    @hook_config(can_jump_to=["end"])
    async def abefore_model(
        self, state: AgentState, runtime: Runtime[Any]
    ) -> dict[str, Any] | None:
        return self.before_model(state, runtime)
