import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import replace
from typing import Any

from langchain.agents.middleware import AgentMiddleware, ModelRequest, ModelResponse
from langchain_core.messages import BaseMessage, ToolMessage
from langgraph.prebuilt.tool_node import ToolCallRequest
from langgraph.types import Command, Overwrite, Send

from agent.assistant.redactor import Redactor


class RedactionMiddleware(AgentMiddleware):
    """Redacts everything sent to the model, including the user's own messages and the prompt.

    Tool results are redacted before they enter the conversation too, so the stored conversation
    holds no more than the model saw (#46). So is what a Command a tool returns writes to the
    state or sends to a node. A Command holding a value that cannot be redacted is refused: the
    tool call gets an error ToolMessage in its place, so the turn goes on and nothing unredacted
    is kept. So is one where two keys of a dict would name the same server, as keeping one would
    drop the other's value unseen. The user's message and answers are redacted by the assistant
    before it starts the turn.
    """

    def __init__(self, redactor: Redactor) -> None:
        super().__init__()
        self.redactor = redactor

    async def awrap_model_call(
        self,
        request: ModelRequest[Any],
        handler: Callable[[ModelRequest[Any]], Awaitable[ModelResponse[Any]]],
    ) -> ModelResponse[Any]:
        redact = self.redactor.redact
        overrides: dict[str, Any] = {"messages": await asyncio.to_thread(redact, request.messages)}
        if (system := request.system_message) is not None:
            [overrides["system_message"]] = await asyncio.to_thread(redact, [system])
        return await handler(request.override(**overrides))

    async def awrap_tool_call(
        self,
        request: ToolCallRequest,
        handler: Callable[[ToolCallRequest], Awaitable[ToolMessage | Command[Any]]],
    ) -> ToolMessage | Command[Any]:
        result = await handler(request)
        if isinstance(result, ToolMessage):
            [redacted] = await asyncio.to_thread(self.redactor.redact, [result])
            return redacted
        try:
            return await asyncio.to_thread(
                lambda: replace(
                    result, update=self._update(result.update), goto=self._goto(result.goto)
                )
            )
        except (TypeError, ValueError) as error:
            # Raising would end the turn with no ToolMessage for the call, and every retry of the
            # conversation would fail the same way. The model is told instead. The errors name
            # types, never values, so the message holds no address.
            return ToolMessage(
                f"The tool's result was refused: {error}",
                tool_call_id=request.tool_call["id"],
                name=request.tool_call["name"],
                status="error",
            )

    def _update(self, update: Any) -> Any:
        """A Command's update: a dict, or a list of (key, value) pairs as LangGraph also takes.

        Its keys name state channels, which the graph defines, so they are kept as they are.
        """
        if update is None:
            return None
        if isinstance(update, dict):
            return {key: self._redacted(value) for key, value in update.items()}
        if isinstance(update, list | tuple) and all(_is_pair(item) for item in update):
            return [(key, self._redacted(value)) for key, value in update]
        # A state object or a bare value is read by LangGraph in ways not checked here. Refused,
        # so that a new tool cannot keep an address in the conversation unseen (SEC-04).
        name = type(update).__name__
        raise TypeError(f"A Command update of type {name} cannot be redacted")

    def _goto(self, goto: Any) -> Any:
        """Where a Command goes next. A Send carries input to a node, so it is redacted too."""
        if isinstance(goto, Send):
            return self._sent(goto)
        if isinstance(goto, list | tuple):
            return type(goto)(self._sent(item) if isinstance(item, Send) else item for item in goto)
        return goto

    def _sent(self, send: Send) -> Send:
        return Send(send.node, self._redacted(send.arg), timeout=send.timeout)

    def _redacted(self, value: Any) -> Any:
        """A value given to the state: messages, lists, tuples and dicts of them, or plain values.

        An Overwrite is redacted inside, and a dict's keys as well as its values. Any other object,
        such as a state object, is refused: it could hold an address in a field not checked here
        (SEC-04).
        """
        if isinstance(value, BaseMessage):
            [redacted] = self.redactor.redact([value])
            return redacted
        if isinstance(value, Overwrite):
            return Overwrite(self._redacted(value.value))
        if isinstance(value, list):
            return [self._redacted(item) for item in value]
        if isinstance(value, tuple):
            # Also a message given as a (role, content) pair.
            return tuple(self._redacted(item) for item in value)
        if isinstance(value, dict):
            return self._redacted_dict(value)
        if isinstance(value, str):
            return self.redactor.redact_value(value)
        if value is None or isinstance(value, bool | int | float):
            return value
        raise TypeError(f"A value of type {type(value).__name__} cannot be redacted")

    def _redacted_dict(self, value: dict[Any, Any]) -> dict[str, Any]:
        """A dict with its keys redacted too, as an address may be a key, such as notes by server.

        A key that is not text is refused, as are two keys that name the same server once
        redacted, such as its address and its name: keeping one would drop the other's value.
        """
        redacted: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError(f"A key of type {type(key).__name__} cannot be redacted")
            name = self.redactor.redact_value(key)
            if name in redacted:
                raise ValueError("Two keys of a dict name the same server once redacted")
            redacted[name] = self._redacted(item)
        return redacted


def _is_pair(item: Any) -> bool:
    return isinstance(item, tuple) and len(item) == 2 and isinstance(item[0], str)
