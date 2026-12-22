from abc import ABC, abstractmethod
from typing import Any

from langchain_core.language_models import BaseChatModel, ModelProfile

from agent.models.model_option import ModelOption
from agent.models.reasoning_effort import ReasoningEffort


class ModelProvider(ABC):
    name: str
    label: str

    @property
    @abstractmethod
    def destination(self) -> str:
        """Where conversations and scan results are sent. Shown when the user picks a model."""

    @abstractmethod
    def missing_setting(self) -> str | None:
        """Name of a required environment variable that is unset, or None if ready to use."""

    def models(self) -> tuple[ModelOption, ...]:
        """The models to offer in the picker. The settings can name others,
        in '<provider>:<model ID>'; a browser cannot (is_offered)."""
        return ()

    @abstractmethod
    def create(self, model: str, **kwargs: Any) -> BaseChatModel: ...

    def effort_settings(self, model: BaseChatModel, effort: ReasoningEffort) -> dict[str, Any]:
        """Settings to bind for one call with this effort, or {} if the model may not support it.

        With {} the model is called at its own default effort. An unsupported option could make
        the call fail, which stops the conversation (MDL-04), so leaving the effort out is safer.
        """
        return {}

    def thinking_settings(self, model: BaseChatModel, effort: str | None) -> dict[str, Any]:
        """Settings to bind so the model also sends a summary of its thinking, for a conversation.

        It is only shown while the user waits. {} if asking for it could make the call fail.
        `effort` is the level bound beside these. The settings hold it if they replace it.
        """
        return {}

    def profile(self, model: str) -> ModelProfile:
        """What LangChain knows about the model, such as its reasoning effort levels. Empty if it
        knows nothing. Needs the provider's settings, like create."""
        return self.create(model).profile or {}
