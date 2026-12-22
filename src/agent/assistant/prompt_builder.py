from collections.abc import Mapping, Sequence
from html import escape

from langchain_core.tools import BaseTool

from agent.assistant.check_writing_guide import CHECK_WRITING_GUIDE
from agent.assistant.system_prompt import (
    GUIDE_TOOL,
    ROLE,
    TASK_ROLE,
    TOOL_RULES,
    WRITE_TOOL,
)
from agent.assistant.visible_text import visible_text


class PromptBuilder:
    """Puts the system prompt together from its sections (docs/design/system-prompt.md).

    Sections that rarely change come first, so the start of the prompt stays the same and the
    prompt cache keeps working:

    1. role, instructions and scope; a remediation conversation has a `role` of its own (REM-01),
       and a task (#78) its fixed rules and its instructions
    2. when to use each tool, only for the tools the assistant has
    3. MCP connections: there are none yet, so the section is left out
    4. memory: the user's saved answer settings (#47)
    5. summary: the earlier part of a compacted conversation (#51)

    With the read_guide tool come the names and descriptions of the guides it reads (#113), at
    the end of section 2. They change only when the code is deployed.

    With the write_check tool comes the check language (AGT-01), after the rules of the tools.

    Memory and summary are data, wrapped in tags the model is told not to obey (SEC-06). The
    tools share their rules with the conversation; a task without tools has no tool section.
    """

    def __init__(
        self,
        tools: Sequence[BaseTool],
        instructions: str | None = None,
        *,
        guides: Mapping[str, str] | None = None,
        role: str = ROLE,
    ) -> None:
        if missing := [tool.name for tool in tools if tool.name not in TOOL_RULES]:
            raise ValueError(f"No usage rule for tools: {', '.join(missing)}")
        self._rules = {tool.name: TOOL_RULES[tool.name] for tool in tools}
        if (GUIDE_TOOL in self._rules) != bool(guides):
            raise ValueError(f"{GUIDE_TOOL} and the list of guides go together")
        self._instructions = instructions
        self._role = role
        self._guides = dict(guides or {})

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
        if self._guides:
            # Names and descriptions only: a body is read with the tool when needed (#113).
            listed = "\n".join(f"  - {name}: {text}" for name, text in self._guides.items())
            rules = f"{rules}\n- The guides {GUIDE_TOOL} can read:\n{listed}"
        if self._instructions is None:
            sections = [f"{self._role}\nWhen to use the tools:\n{rules}\n"]
        else:
            sections = [f"{TASK_ROLE}\nThe task:\n{self._instructions}\n"]
            if rules:
                sections.append(f"When to use the tools:\n{rules}\n")
        if WRITE_TOOL in self._rules:
            sections.append(CHECK_WRITING_GUIDE)
        if memory:
            settings = "\n".join(f"{key}={value}" for key, value in memory.items())
            sections.append(_data("memory", f"The user's answer settings:\n{settings}"))
        if summary:
            sections.append(_data("summary", summary))
        return "\n".join(sections)


def _data(tag: str, text: str) -> str:
    # Escaped, so text from a server or a model cannot close the tag and pose as instructions.
    # Hidden characters are replaced too (#171).
    return f"<{tag}>\n{escape(visible_text(text), quote=False)}\n</{tag}>\n"
