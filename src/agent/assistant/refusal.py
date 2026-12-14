from langchain_core.messages import AIMessage


def refusal_reason(message: AIMessage) -> str | None:
    """Return why the model refused, or None if it did not.

    Each provider reports refusals differently in the response metadata, e.g. as a stop reason.
    """
    raise NotImplementedError
