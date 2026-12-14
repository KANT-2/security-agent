import pytest
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage

from agent.models import PROVIDERS, ModelProvider, available_providers, create_model


@pytest.mark.parametrize(
    ("spec", "message"),
    [
        ("openai", "Expected"),
        ("openai:", "Expected"),
        ("unknown:x", "Unknown provider"),
        ("", "Unknown provider"),
        ("openai_compatible:x", "OPENAI_COMPATIBLE_BASE_URL"),
    ],
)
def test_invalid_selection_is_explained(spec, message):
    with pytest.raises(ValueError, match=message):
        create_model(spec)


def test_only_configured_providers_are_offered(monkeypatch):
    assert available_providers() == []
    monkeypatch.setenv("OPENAI_API_KEY", "")
    monkeypatch.setenv("GOOGLE_API_KEY", "dummy")
    monkeypatch.setenv("OPENAI_COMPATIBLE_BASE_URL", "http://user:secret@llm.internal:8000/v1")
    assert {p.name: p.destination for p in available_providers()} == {
        "google_genai": "Google",
        "openai_compatible": "llm.internal:8000",
    }


def test_new_provider_needs_only_the_interface(monkeypatch):
    class Custom(ModelProvider):
        name, label, destination = "custom", "사내 모델", "사내망"

        def missing_setting(self):
            return None

        def create(self, model, **kwargs):
            return GenericFakeChatModel(messages=iter([AIMessage(model)]))

    monkeypatch.setitem(PROVIDERS, "custom", Custom())
    assert "custom" in [p.name for p in available_providers()]
    assert create_model("custom:m1").invoke("안녕").content == "m1"
