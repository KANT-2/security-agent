import pytest
from langchain_core.messages import AIMessage

from agent.assistant.refusal import refusal_reason

# Refusals as each provider's LangChain integration reports them: copied from what the integrations
# build out of the providers' responses.
REFUSALS = {
    "anthropic": (
        AIMessage(
            "",
            response_metadata={
                "model_provider": "anthropic",
                "finish_reason": "refusal",
                "normalized_finish_reason": "refusal",
                "stop_reason": "refusal",
                "stop_details": {"category": "cyber", "explanation": None, "type": "refusal"},
            },
        ),
        "cyber",
    ),
    "openai": (
        AIMessage(
            "",
            additional_kwargs={"refusal": "I can't help with that."},
            response_metadata={
                "model_provider": "openai",
                "finish_reason": "stop",
                "normalized_finish_reason": "refusal",
            },
        ),
        "I can't help with that.",
    ),
    "google_genai": (
        AIMessage(
            "",
            response_metadata={
                "model_provider": "google_genai",
                "finish_reason": "SAFETY",
                "normalized_finish_reason": "refusal",
            },
        ),
        "SAFETY",
    ),
}
ANSWERS = {
    "anthropic": {"stop_reason": "end_turn", "finish_reason": "end_turn"},
    "openai": {"finish_reason": "stop"},
    "google_genai": {"finish_reason": "STOP"},
}


@pytest.mark.parametrize("provider", ["anthropic", "openai", "google_genai"])
def test_refusal_is_recognized(provider):
    """An ordinary answer gives None."""
    refusal, reason = REFUSALS[provider]
    assert refusal_reason(refusal) == reason
    answer = AIMessage(
        "Port 23 is closed.",
        response_metadata={
            "model_provider": provider,
            "normalized_finish_reason": "stop",
            **ANSWERS[provider],
        },
    )
    assert refusal_reason(answer) is None


def test_explanation_comes_with_its_category():
    details = {"category": "cyber", "explanation": "It could enable exploits.", "type": "refusal"}
    refusal = AIMessage(
        "",
        response_metadata={
            "model_provider": "anthropic",
            "stop_reason": "refusal",
            "stop_details": details,
        },
    )
    assert refusal_reason(refusal) == "It could enable exploits. (cyber)"


@pytest.mark.parametrize(
    ("metadata", "reason"),
    [
        (
            {"model_provider": "openai", "finish_reason": "content_filter"},
            "Stopped by the provider's content filter",
        ),
        (
            {"model_provider": "google_genai", "finish_reason": "RECITATION"},
            "Stopped by the provider's content filter (RECITATION)",
        ),
    ],
)
def test_content_filter_is_a_refusal(metadata, reason):
    """The provider would not let the answer out, so another model is not tried either."""
    stopped = {**metadata, "normalized_finish_reason": "content_filter"}
    assert refusal_reason(AIMessage("", response_metadata=stopped)) == reason


def test_streamed_refusal_without_its_text_still_counts():
    """A streamed answer may keep only the normalized finish reason."""
    streamed = {"model_provider": "openai", "finish_reason": "stop"}
    message = AIMessage("", response_metadata={**streamed, "normalized_finish_reason": "refusal"})
    assert refusal_reason(message) == "The provider gave no reason"
