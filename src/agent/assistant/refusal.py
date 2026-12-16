from typing import Any

from langchain_core.messages import AIMessage

# What a refusal block's extras may name: Anthropic's policy category, Gemini's reasons.
LABELS = ("category", "finish_reason", "block_reason")


def refusal_reason(message: AIMessage) -> str | None:
    """Return why the model refused, or None if it did not.

    Each provider reports refusals differently in the response metadata, e.g. as a stop reason.
    LangChain's integrations turn them into a refusal content block and a normalized finish
    reason, so nothing here is written per provider. Refusals the model writes as ordinary text
    are not detected.
    """
    for block in message.content_blocks:
        if block["type"] == "refusal":
            return _described(block)
    # A streamed answer may carry only the finish reason, as LangChain normalizes it.
    finish = message.response_metadata.get("normalized_finish_reason")
    if finish == "refusal":
        return "The provider gave no reason"
    if finish == "content_filter":
        raw = message.response_metadata.get("finish_reason")
        detail = f" ({raw})" if raw and raw != finish else ""
        return f"Stopped by the provider's content filter{detail}"
    return None


def _described(block: Any) -> str:
    """The provider's explanation and its labels, such as Anthropic's `cyber`."""
    extras = block.get("extras") or {}
    labels = ", ".join(str(extras[key]) for key in LABELS if extras.get(key))
    text = (block.get("refusal") or "").strip()
    if text and labels:
        return f"{text} ({labels})"
    return text or labels or "The provider gave no reason"
