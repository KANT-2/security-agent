"""What a model's reply holds, for every automatic job that calls a model (#66, #78)."""

import json

from langchain_core.messages import BaseMessage


def one_call(reply: BaseMessage) -> bool:
    """Whether the reply holds exactly one tool call and no broken one. Two answers are none."""
    return len(getattr(reply, "tool_calls", [])) == 1 and not getattr(
        reply, "invalid_tool_calls", []
    )


def returned(reply: BaseMessage) -> str:
    """What the model returned: its text, then all its tool calls as JSON. No thinking."""
    calls = [
        {"name": call["name"], "args": call["args"]}
        for call in [*getattr(reply, "tool_calls", []), *getattr(reply, "invalid_tool_calls", [])]
    ]
    parts = [reply.text] if reply.text else []
    if calls:
        parts.append(json.dumps(calls, ensure_ascii=False, default=str))
    return "\n".join(parts)
