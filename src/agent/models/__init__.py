"""Model selection.

Other code depends only on ModelProvider. Each *_provider.py file handles one provider.
To add one, implement ModelProvider in a new file and add it to PROVIDERS in registry.py.
"""

from agent.models.model_option import ModelOption
from agent.models.model_provider import ModelProvider
from agent.models.registry import PROVIDERS, available_providers, create_model

__all__ = ["PROVIDERS", "ModelOption", "ModelProvider", "available_providers", "create_model"]
