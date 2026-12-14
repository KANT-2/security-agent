"""The available providers and how to select one."""

from typing import Any

from langchain_core.language_models import BaseChatModel

from agent.models.hosted_provider import HostedProvider
from agent.models.model_provider import ModelProvider
from agent.models.openai_compatible_provider import OpenAICompatibleProvider

PROVIDERS: dict[str, ModelProvider] = {
    provider.name: provider
    for provider in (
        HostedProvider("anthropic", "Anthropic", "ANTHROPIC_API_KEY"),
        HostedProvider("openai", "OpenAI", "OPENAI_API_KEY"),
        HostedProvider("google_genai", "Google", "GOOGLE_API_KEY"),
        OpenAICompatibleProvider(),
    )
}


def available_providers() -> list[ModelProvider]:
    """Providers that are configured and can be offered to the user."""
    return [provider for provider in PROVIDERS.values() if provider.missing_setting() is None]


def create_model(spec: str, **kwargs: Any) -> BaseChatModel:
    """Create a model from '<provider>:<model ID>', e.g. anthropic:claude-opus-5-5."""
    name, _, model = spec.partition(":")
    provider = PROVIDERS.get(name)
    if provider is None:
        raise ValueError(f"Unknown provider {name!r}. Available: {', '.join(PROVIDERS)}")
    if not model:
        raise ValueError(f"Expected '{name}:<model ID>', got {spec!r}")
    if missing := provider.missing_setting():
        raise ValueError(f"Set {missing} to use {provider.label}")
    return provider.create(model, **kwargs)
