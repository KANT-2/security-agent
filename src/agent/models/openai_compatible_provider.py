import os
from typing import Any
from urllib.parse import urlsplit

from langchain_core.language_models import BaseChatModel
from langchain_openai import ChatOpenAI

from agent.models.model_option import ModelOption
from agent.models.model_provider import ModelProvider
from agent.models.reasoning_effort import ReasoningEffort
from agent.settings import first_missing


class OpenAICompatibleProvider(ModelProvider):
    """An OpenAI-compatible server (vLLM, Ollama, OpenRouter, etc.)."""

    name = "openai_compatible"
    label = "OpenAI-compatible server"

    @property
    def destination(self) -> str:
        # Leave out any credentials embedded in the URL.
        return urlsplit(os.getenv("OPENAI_COMPATIBLE_BASE_URL", "")).netloc.rpartition("@")[2]

    def missing_setting(self) -> str | None:
        return first_missing("OPENAI_COMPATIBLE_BASE_URL")

    def models(self) -> tuple[ModelOption, ...]:
        """The models named in OPENAI_COMPATIBLE_MODELS, separated by commas."""
        names = os.getenv("OPENAI_COMPATIBLE_MODELS", "").split(",")
        return tuple(ModelOption(name.strip(), name.strip()) for name in names if name.strip())

    def create(self, model: str, **kwargs: Any) -> BaseChatModel:
        return ChatOpenAI(
            model=model,
            base_url=os.environ["OPENAI_COMPATIBLE_BASE_URL"],
            # If this is empty, ChatOpenAI falls back to OPENAI_API_KEY and would leak the real key
            # to another server, so always set it.
            api_key=os.getenv("OPENAI_COMPATIBLE_API_KEY") or "not-needed",
            # Most compatible servers only support Chat Completions.
            use_responses_api=False,
            **kwargs,
        )

    def effort_settings(self, model: BaseChatModel, effort: ReasoningEffort) -> dict[str, Any]:
        # Servers such as vLLM or Ollama may reject reasoning_effort, so it is sent only when the
        # administrator says the server supports it.
        if os.getenv("OPENAI_COMPATIBLE_REASONING_EFFORT", "").lower() != "true":
            return {}
        return {"reasoning_effort": effort.value}
