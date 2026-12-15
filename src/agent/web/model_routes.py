from fastapi import APIRouter

from agent.models import ModelOption, ModelProvider, available_providers
from agent.web.model_summary import ModelSummary


def model_router() -> APIRouter:
    """The models of configured providers only. None is picked for the user (MDL-01)."""
    router = APIRouter(prefix="/api/models", tags=["models"])

    @router.get("")
    def list_models() -> list[ModelSummary]:
        return [
            _summary(provider, option)
            for provider in available_providers()
            for option in provider.models()
        ]

    return router


def _summary(provider: ModelProvider, option: ModelOption) -> ModelSummary:
    profile = provider.profile(option.id)
    efforts = profile.get("reasoning_effort_levels", [])
    # A default that is not a level cannot be picked again, so it is shown as the provider's own.
    default = profile.get("reasoning_effort_default")
    return ModelSummary(
        id=f"{provider.name}:{option.id}",
        name=option.name,
        provider=provider.name,
        provider_label=provider.label,
        destination=provider.destination,
        efforts=efforts,
        default_effort=default if default in efforts else None,
    )
