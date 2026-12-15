"""Model selection.

Other code depends only on ModelProvider. Each *_provider.py file handles one provider.
To add one, implement ModelProvider in a new file and add it to PROVIDERS in registry.py.
"""

from agent.models.model_provider import ModelProvider
from agent.models.model_task import ModelTask
from agent.models.reasoning_effort import ReasoningEffort
from agent.models.registry import (
    PROVIDERS,
    available_providers,
    create_model,
    create_task_model,
    effort_settings,
)

__all__ = [
    "PROVIDERS",
    "ModelProvider",
    "ModelTask",
    "ReasoningEffort",
    "available_providers",
    "create_model",
    "create_task_model",
    "effort_settings",
]
