from abc import ABC, abstractmethod
from typing import Any

from langchain_core.language_models import BaseChatModel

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

    @abstractmethod
    def create(self, model: str, **kwargs: Any) -> BaseChatModel: ...

    def effort_settings(self, model: BaseChatModel, effort: ReasoningEffort) -> dict[str, Any]:
        """Settings to bind for one call with this effort, or {} if the model may not support it.

        With {} the model is called at its own default effort. An unsupported option could make
        the call fail, which stops the conversation (MDL-04), so leaving the effort out is safer.
        """
        return {}
