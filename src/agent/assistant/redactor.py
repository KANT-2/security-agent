import re
from collections.abc import Callable
from typing import Any

from langchain_core.messages import AIMessage, AnyMessage

from agent.servers import ServerStore


class Redactor:
    """Removes what the model must not see (SEC-04)."""

    def __init__(self, servers: ServerStore, replacement: str | None = None) -> None:
        """`replacement` is the text an address becomes. None: the name of its server."""
        self.servers = servers
        self.replacement = replacement

    def replacing_with(self, replacement: str) -> "Redactor":
        """A redactor for the same servers that turns every address into `replacement`.

        For a model that must not see server names either, such as a task's (AGT-05).
        """
        return Redactor(self.servers, replacement)

    def redact(self, messages: list[AnyMessage]) -> list[AnyMessage]:
        """Return copies with the addresses of registered servers replaced by their names.

        With a `replacement`, every address becomes that text instead.

        Every text the model reads is covered: the content of each kind of message, tool calls
        and the provider's raw form of them. An address is replaced only where it stands alone,
        so 10.0.0.1 stays in 10.0.0.15, and host names match in any case. The servers are read on
        every call, so a server registered during a conversation is covered from then on.
        Registration keeps names and addresses apart, so redacting a copy again changes nothing.
        """
        replaced = self._replacer()
        copies = []
        for message in messages:
            update = {
                "content": replaced(message.content),
                "additional_kwargs": replaced(message.additional_kwargs),
            }
            if isinstance(message, AIMessage):
                update["tool_calls"] = replaced(message.tool_calls)
                update["invalid_tool_calls"] = replaced(message.invalid_tool_calls)
            copies.append(message.model_copy(update=update))
        return copies

    def redact_value(self, value: Any) -> Any:
        """Return a copy of text, or of lists and dicts of it, with addresses replaced by names.

        For what is kept besides messages, such as the user's answers to a question (#46).
        """
        return self._replacer()(value)

    def _replacer(self) -> Callable[[Any], Any]:
        names = {server.address.lower(): server.name for server in self.servers.all()}
        # Longest first, so an address inside a longer one is not replaced on its own.
        addresses = "|".join(re.escape(a) for a in sorted(names, key=len, reverse=True))
        pattern = re.compile(rf"(?<![\w.-])(?:{addresses})(?![\w-]|\.[\w-])", re.IGNORECASE)

        def replaced(value: Any) -> Any:
            if isinstance(value, str):
                if not names:
                    return value
                return pattern.sub(
                    lambda match: self.replacement or names[match.group(0).lower()], value
                )
            if isinstance(value, list):
                return [replaced(item) for item in value]
            if isinstance(value, dict):
                return {key: replaced(item) for key, item in value.items()}
            return value

        return replaced
