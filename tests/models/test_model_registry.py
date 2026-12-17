import json
from pathlib import Path

import pytest
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage, HumanMessage

from agent.models import (
    PROVIDERS,
    ModelProvider,
    available_providers,
    chosen_effort_settings,
    create_model,
)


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


def test_each_hosted_provider_offers_its_current_models():
    for name in ("anthropic", "openai", "google_genai"):
        models = PROVIDERS[name].models()
        assert models and all(m.id and m.name for m in models)
    assert "claude-opus-5-5" in [m.id for m in PROVIDERS["anthropic"].models()]


def test_each_offered_model_is_described_on_the_screen():
    """The screen's language files hold the words about each model; none may be missing."""
    words = json.loads((Path(__file__).parents[2] / "frontend/src/i18n/ko.json").read_text("utf-8"))
    described = words["model"]["descriptions"]
    for name in ("anthropic", "openai", "google_genai"):
        for model in PROVIDERS[name].models():
            assert f"{name}:{model.id}" in described


def test_reasoning_effort_levels_come_from_the_langchain_profile(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "placeholder")
    profile = PROVIDERS["anthropic"].profile("claude-opus-5-5")
    assert {"low", "xhigh"} <= set(profile["reasoning_effort_levels"])
    assert "reasoning_effort_levels" not in PROVIDERS["anthropic"].profile("claude-unlisted")


@pytest.mark.parametrize(
    ("spec", "effort"),
    [
        # Levels outside the three every provider has, which only a user's pick uses.
        ("anthropic:claude-opus-5-5", "xhigh"),
        ("openai:gpt-6-luna", "none"),
        ("google_genai:gemini-4-neon", "low"),
    ],
)
def test_reasoning_effort_the_user_picked_is_a_setting_of_each_call(monkeypatch, spec, effort):
    """MDL-01: the picked level is sent with each call; without a pick nothing is."""
    for key in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GOOGLE_API_KEY"):
        monkeypatch.setenv(key, "placeholder")
    model = create_model(spec)
    assert chosen_effort_settings(spec, model, effort) == {"reasoning_effort": effort}
    assert chosen_effort_settings(spec, model, None) == {}


def test_picked_level_reaches_the_provider_request(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "placeholder")
    model = create_model("anthropic:claude-opus-5-5")
    payload = model._get_request_payload([HumanMessage("Hi")], reasoning_effort="xhigh")
    assert payload["output_config"] == {"effort": "xhigh"}


@pytest.mark.parametrize(
    ("spec", "effort", "message"),
    [
        ("google_genai:gemini-4-carbon", "xhigh", "takes reasoning effort low, medium, high"),
        ("anthropic:claude-opus-5-5", "minimal", "not 'minimal'"),
        ("anthropic:claude-unlisted", "high", "no reasoning effort levels"),
    ],
)
def test_reasoning_effort_the_model_does_not_take_is_refused(monkeypatch, spec, effort, message):
    for key in ("ANTHROPIC_API_KEY", "GOOGLE_API_KEY"):
        monkeypatch.setenv(key, "placeholder")
    with pytest.raises(ValueError, match=message):
        chosen_effort_settings(spec, create_model(spec), effort)


def test_compatible_server_offers_the_models_named_in_settings(monkeypatch):
    provider = PROVIDERS["openai_compatible"]
    assert provider.models() == ()
    monkeypatch.setenv("OPENAI_COMPATIBLE_MODELS", " qwen3:8b, ,llama4 ")
    assert [(m.id, m.name) for m in provider.models()] == [
        ("qwen3:8b", "qwen3:8b"),
        ("llama4", "llama4"),
    ]
