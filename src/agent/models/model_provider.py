from abc import ABC, abstractmethod
from typing import Any

from langchain_core.language_models import BaseChatModel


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

    @abstractmethod
    def create(self, model: str, **kwargs: Any) -> BaseChatModel: ...
