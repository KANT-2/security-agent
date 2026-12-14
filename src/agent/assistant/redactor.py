from langchain_core.messages import AnyMessage

from agent.servers import ServerStore


class Redactor:
    """Removes what the model must not see (SEC-04)."""

    def __init__(self, servers: ServerStore) -> None:
        self.servers = servers

    def redact(self, messages: list[AnyMessage]) -> list[AnyMessage]:
        """Return copies with the addresses of registered servers replaced by their names."""
        raise NotImplementedError
