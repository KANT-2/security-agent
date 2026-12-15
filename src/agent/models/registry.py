"""The available providers and how to select one."""

from typing import Any

from langchain_core.language_models import BaseChatModel, LanguageModelInput
from langchain_core.messages import AIMessage
from langchain_core.runnables import Runnable

from agent.models.hosted_provider import HostedProvider
from agent.models.model_provider import ModelProvider
from agent.models.model_task import ModelTask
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
    provider, model = _parse(spec)
    if missing := provider.missing_setting():
        raise ValueError(f"Set {missing} to use {provider.label}")
    return provider.create(model, **kwargs)


def effort_settings(spec: str, model: BaseChatModel, task: ModelTask) -> dict[str, Any]:
    """Settings to bind when calling `model`, created from `spec`, for `task`.

    Empty when the model may not support the task's effort; it then runs at its own default.
    """
    provider, _ = _parse(spec)
    return provider.effort_settings(model, task.effort)


def create_task_model(spec: str, task: ModelTask) -> Runnable[LanguageModelInput, AIMessage]:
    """The model from `spec`, called at the effort for `task`. For calls outside a conversation."""
    model = create_model(spec)
    return model.bind(**effort_settings(spec, model, task))


def _parse(spec: str) -> tuple[ModelProvider, str]:
    name, _, model = spec.partition(":")
    provider = PROVIDERS.get(name)
    if provider is None:
        raise ValueError(f"Unknown provider {name!r}. Available: {', '.join(PROVIDERS)}")
    if not model:
        raise ValueError(f"Expected '{name}:<model ID>', got {spec!r}")
    return provider, model
