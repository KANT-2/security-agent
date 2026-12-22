"""Model selection.

Other code depends only on ModelProvider. Each *_provider.py file handles one provider.
To add one, implement ModelProvider in a new file and add it to PROVIDERS in registry.py.
"""

from agent.models.model_availability import ModelAvailability
from agent.models.model_option import ModelOption
from agent.models.model_provider import ModelProvider
from agent.models.model_task import ModelTask
from agent.models.reasoning_effort import ReasoningEffort
from agent.models.registry import (
    PROVIDERS,
    available_providers,
    chosen_effort_settings,
    conversation_settings,
    create_model,
    create_task_model,
    effort_settings,
    is_offered,
)

__all__ = [
    "PROVIDERS",
    "ModelAvailability",
    "ModelOption",
    "ModelProvider",
    "ModelTask",
    "ReasoningEffort",
    "available_providers",
    "chosen_effort_settings",
    "conversation_settings",
    "create_model",
    "create_task_model",
    "effort_settings",
    "is_offered",
]
