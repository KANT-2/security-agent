from typing import Any

from langchain.chat_models import init_chat_model
from langchain_core.language_models import BaseChatModel

from agent.models.model_option import ModelOption
from agent.models.model_provider import ModelProvider
from agent.models.reasoning_effort import ReasoningEffort
from agent.settings import first_missing


class HostedProvider(ModelProvider):
    """A provider that only needs an API key."""

    def __init__(
        self, name: str, label: str, key_env: str, models: tuple[ModelOption, ...] = ()
    ) -> None:
        self.name, self.label, self.key_env = name, label, key_env
        self._models = models

    @property
    def destination(self) -> str:
        return self.label

    def missing_setting(self) -> str | None:
        return first_missing(self.key_env)

    def models(self) -> tuple[ModelOption, ...]:
        return self._models

    def create(self, model: str, **kwargs: Any) -> BaseChatModel:
        return init_chat_model(model, model_provider=self.name, **kwargs)

    def effort_settings(self, model: BaseChatModel, effort: ReasoningEffort) -> dict[str, Any]:
        # All three providers take reasoning_effort per call and translate it themselves. Only
        # send it when the model profile lists the level; the profile is empty for some models.
        levels = (model.profile or {}).get("reasoning_effort_levels") or ()
        return {"reasoning_effort": effort.value} if effort.value in levels else {}
