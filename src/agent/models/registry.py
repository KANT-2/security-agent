"""The available providers and how to select one."""

from typing import Any

from langchain_core.language_models import BaseChatModel, LanguageModelInput
from langchain_core.messages import AIMessage
from langchain_core.runnables import Runnable

from agent.models.hosted_provider import HostedProvider
from agent.models.model_option import ModelOption
from agent.models.model_provider import ModelProvider
from agent.models.model_task import ModelTask
from agent.models.openai_compatible_provider import OpenAICompatibleProvider

# The current models with tool calling, from each provider's model page on 2026-12-15:
# platform.claude.com/docs/en/about-claude/models/overview, developers.openai.com/api/docs/models
# and aistudio.google.com/docs/models. Update them when the providers change their models, and add
# their descriptions to the screen's language files (frontend/src/i18n). Their reasoning effort
# levels come from LangChain's model profiles.
ANTHROPIC_MODELS = (
    ModelOption("claude-fable-5-2", "Claude Fable 5.2"),
    ModelOption("claude-opus-5-5", "Claude Opus 5.5"),
    ModelOption("claude-sonnet-5-5", "Claude Sonnet 5.5"),
    ModelOption("claude-haiku-5-5", "Claude Haiku 5.5"),
)
OPENAI_MODELS = (
    ModelOption("gpt-6.3-astra", "GPT-6.3 Astra"),
    ModelOption("gpt-6.2-sol", "GPT-6.2 Sol"),
    ModelOption("gpt-6.1-terra", "GPT-6.1 Terra"),
    ModelOption("gpt-6-luna", "GPT-6 Luna"),
)
GOOGLE_MODELS = (
    ModelOption("gemini-4-carbon", "Gemini 4 Carbon"),
    ModelOption("gemini-4-neon", "Gemini 4 Neon"),
    ModelOption("gemini-4-hydrogen", "Gemini 4 Hydrogen"),
    ModelOption("gemini-3.5-flash-lite", "Gemini 3.5 Flash-Lite"),
)

PROVIDERS: dict[str, ModelProvider] = {
    provider.name: provider
    for provider in (
        HostedProvider("anthropic", "Anthropic", "ANTHROPIC_API_KEY", ANTHROPIC_MODELS),
        HostedProvider("openai", "OpenAI", "OPENAI_API_KEY", OPENAI_MODELS),
        HostedProvider("google_genai", "Google", "GOOGLE_API_KEY", GOOGLE_MODELS),
        OpenAICompatibleProvider(),
    )
}


def available_providers() -> list[ModelProvider]:
    """Providers that are configured and can be offered to the user."""
    return [provider for provider in PROVIDERS.values() if provider.missing_setting() is None]


def is_offered(spec: str) -> bool:
    """Whether a model is one the user can pick: of a configured provider, and in its list."""
    name, _, model = spec.partition(":")
    return any(
        provider.name == name and any(option.id == model for option in provider.models())
        for provider in available_providers()
    )


def create_model(spec: str, **kwargs: Any) -> BaseChatModel:
    """Create a model from '<provider>:<model ID>', e.g. anthropic:claude-opus-5-5."""
    provider, model = _parse(spec)
    if missing := provider.missing_setting():
        raise ValueError(f"Set {missing} to use {provider.label}")
    return provider.create(model, **kwargs)


def effort_settings(spec: str, model: BaseChatModel, task: ModelTask) -> dict[str, Any]:
    """Settings to bind when calling `model`, created from `spec`, for `task`.

    Empty when the model may not support the task's effort; it then runs at its own default.
    Empty for CHAT too: a conversation uses the effort the user picked (chosen_effort_settings).
    """
    provider, _ = _parse(spec)
    if task.effort is None:
        return {}
    return provider.effort_settings(model, task.effort)


def chosen_effort_settings(spec: str, model: BaseChatModel, effort: str | None) -> dict[str, Any]:
    """Settings to bind when calling `model`, created from `spec`, at the effort the user chose.

    The user picks one of the levels in the model's LangChain profile (MDL-01). Without a pick
    nothing is sent and the model runs at its own default. A level the model does not take is
    refused rather than left out, so the user is not told one effort and given another.
    """
    if effort is None:
        return {}
    levels = (model.profile or {}).get("reasoning_effort_levels") or []
    if not levels:
        raise ValueError(f"{spec} has no reasoning effort levels to pick from")
    if effort not in levels:
        raise ValueError(f"{spec} takes reasoning effort {', '.join(levels)}, not {effort!r}")
    return {"reasoning_effort": effort}


def conversation_settings(spec: str, model: BaseChatModel, effort: str | None) -> dict[str, Any]:
    """chosen_effort_settings, and what makes the model send a summary of its thinking too."""
    chosen = chosen_effort_settings(spec, model, effort)
    provider, _ = _parse(spec)
    thinking = provider.thinking_settings(model, effort)
    # OpenAI takes the effort inside `reasoning`, and not beside it.
    return thinking if "reasoning" in thinking else {**chosen, **thinking}


def create_task_model(spec: str, task: ModelTask) -> Runnable[LanguageModelInput, AIMessage]:
    """The model from `spec`, called at the effort for `task`. For calls outside a conversation.

    Only for calls without tools: bind_tools() or with_structured_output() on the result binds
    the unbound model again and drops the effort. To give tools, create the model with
    create_model and bind them with the effort at once:
    `model.bind_tools(tools, **effort_settings(spec, model, task))`.
    """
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
