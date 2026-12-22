"""MDL-01: a browser can only name a model the picker offers."""

import pytest

from agent.models import is_offered


@pytest.mark.parametrize(
    ("spec", "offered"),
    [
        ("anthropic:claude-opus-5-5", True),
        ("anthropic:claude-opus-3", False),
        ("openai:gpt-6-luna", False),
        ("openai_compatible:qwen3:8b", True),
        ("openai_compatible:other", False),
        ("nobody:model", False),
        ("anthropic", False),
        ("", False),
    ],
)
def test_only_listed_models_of_configured_providers_are_offered(monkeypatch, spec, offered):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "not-a-key")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setenv("OPENAI_COMPATIBLE_BASE_URL", "http://localhost:1/v1")
    monkeypatch.setenv("OPENAI_COMPATIBLE_MODELS", "qwen3:8b")
    assert is_offered(spec) is offered
