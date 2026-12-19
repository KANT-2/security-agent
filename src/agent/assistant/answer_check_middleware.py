from typing import Any

from langchain.agents.middleware import AgentMiddleware, AgentState, hook_config
from langchain_core.messages import AIMessage
from langgraph.runtime import Runtime


class AnswerCheckMiddleware(AgentMiddleware):
    """Ends a task run at a reply that cannot lead to an answer, without asking again (#124 G6).

    Such a reply has a broken tool call, calls a tool the run was not given, or calls the answer
    tool together with another call. LangChain would tell the model and call it again, and the
    second reply could become the answer. A task asks once (#78), so the run ends here and its
    owner reads the reply as invalid. Calls of the given tools alone go on as usual.
    """

    def __init__(self, offered: frozenset[str], answer_tool: str | None) -> None:
        super().__init__()
        self._offered = offered
        self._answer_tool = answer_tool

    @hook_config(can_jump_to=["end"])
    def after_model(self, state: AgentState, runtime: Runtime[Any]) -> dict[str, Any] | None:
        messages = state["messages"]
        reply = messages[-1] if messages else None
        if isinstance(reply, AIMessage) and not self.can_go_on(reply):
            return {"jump_to": "end"}
        return None

    @hook_config(can_jump_to=["end"])
    async def aafter_model(self, state: AgentState, runtime: Runtime[Any]) -> dict[str, Any] | None:
        return self.after_model(state, runtime)

    def can_go_on(self, reply: AIMessage) -> bool:
        """Whether the reply's tool calls may run: none broken, all given, the answer alone."""
        names = [call["name"] for call in reply.tool_calls]
        if reply.invalid_tool_calls or any(name not in self._offered for name in names):
            return False
        return self._answer_tool not in names or len(names) == 1
