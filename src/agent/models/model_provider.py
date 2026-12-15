from abc import ABC, abstractmethod
from typing import Any

from langchain_core.language_models import BaseChatModel, ModelProfile

from agent.models.model_option import ModelOption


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
        """The models to offer in the picker. Others can still be named in '<provider>:<model ID>'."""
        return ()

    @abstractmethod
    def create(self, model: str, **kwargs: Any) -> BaseChatModel: ...

    def profile(self, model: str) -> ModelProfile:
        """What LangChain knows about the model, such as its reasoning effort levels. Empty if it
        knows nothing. Needs the provider's settings, like create."""
        return self.create(model).profile or {}
