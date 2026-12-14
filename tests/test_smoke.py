"""Check that a LangChain agent and a LangGraph checkpointer work together without API keys."""

from langchain.agents import create_agent
from langchain.tools import tool
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage, ToolMessage
from langgraph.checkpoint.memory import InMemorySaver


class FakeToolModel(GenericFakeChatModel):
    def bind_tools(self, tools, **kwargs):
        return self


@tool
def add(a: int, b: int) -> int:
    """Add two numbers."""
    return a + b


def test_agent_calls_tool_and_keeps_state():
    model = FakeToolModel(
        messages=iter(
            [
                AIMessage("", tool_calls=[{"name": "add", "args": {"a": 2, "b": 3}, "id": "1"}]),
                AIMessage("5입니다."),
            ]
        )
    )
    agent = create_agent(model, tools=[add], checkpointer=InMemorySaver())
    config = {"configurable": {"thread_id": "smoke"}}

    result = agent.invoke({"messages": [("user", "2+3은?")]}, config)

    tool_results = [m.content for m in result["messages"] if isinstance(m, ToolMessage)]
    assert tool_results == ["5"]
    assert result["messages"][-1].content == "5입니다."
    assert len(agent.get_state(config).values["messages"]) == 4
