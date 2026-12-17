from collections.abc import Mapping, Sequence
from html import escape

from langchain_core.tools import BaseTool

from agent.assistant.system_prompt import ROLE, TASK_ROLE, TOOL_RULES


class PromptBuilder:
    """Puts the system prompt together from its sections (docs/design/system-prompt.md).

    Sections that rarely change come first, so the start of the prompt stays the same and the
    prompt cache keeps working:

    1. role, instructions and scope; for a task (#78), its fixed rules and its instructions
    2. when to use each tool, only for the tools the assistant has
    3. MCP connections: there are none yet, so the section is left out
    4. memory: the user's saved answer settings (#47)
    5. summary: the earlier part of a compacted conversation (#51)

    Memory and summary are data, wrapped in tags the model is told not to obey (SEC-06). The
    tools share their rules with the conversation; a task without tools has no tool section.
    """

    def __init__(self, tools: Sequence[BaseTool], instructions: str | None = None) -> None:
        if missing := [tool.name for tool in tools if tool.name not in TOOL_RULES]:
            raise ValueError(f"No usage rule for tools: {', '.join(missing)}")
        self._rules = {tool.name: TOOL_RULES[tool.name] for tool in tools}
        self._instructions = instructions

    def build(
        self,
        memory: Mapping[str, str] | None = None,
        summary: str | None = None,
        *,
        hidden_tool: str | None = None,
    ) -> str:
        rules = "\n".join(
            f"- {name}: {rule}" for name, rule in self._rules.items() if name != hidden_tool
        )
        if self._instructions is None:
            sections = [f"{ROLE}\nWhen to use the tools:\n{rules}\n"]
        else:
            sections = [f"{TASK_ROLE}\nThe task:\n{self._instructions}\n"]
            if rules:
                sections.append(f"When to use the tools:\n{rules}\n")
        if memory:
            settings = "\n".join(f"{key}={value}" for key, value in memory.items())
            sections.append(_data("memory", f"The user's answer settings:\n{settings}"))
        if summary:
            sections.append(_data("summary", summary))
        return "\n".join(sections)


def _data(tag: str, text: str) -> str:
    # Escaped, so text from a server or a model cannot close the tag and pose as instructions.
    return f"<{tag}>\n{escape(text, quote=False)}\n</{tag}>\n"
