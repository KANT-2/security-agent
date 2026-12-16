from typing import Any

from langchain_core.messages import HumanMessage

from agent.assistant.redactor import Redactor


def redacted_value(redactor: Redactor, value: Any) -> Any:
    """A copy of a text, or of lists and mappings of texts, redacted by the same rule as the
    messages the model reads (SEC-04)."""
    [message] = redactor.redact([HumanMessage("", additional_kwargs={"value": value})])
    return message.additional_kwargs["value"]
