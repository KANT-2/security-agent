"""The answer settings a user may save, and the values each may take (#47).

Only these are kept. Saving one changes a setting, never adds a sentence, so text the model was
shown cannot be saved as instructions (SEC-06), and addresses, file contents and keys have no
place to go (SEC-04). The settings only shape answers: they never decide tools, activations or
suppressions (AGT-04).
"""

from collections.abc import Mapping
from types import MappingProxyType

PREFERENCE_CHOICES: Mapping[str, tuple[str, ...]] = MappingProxyType(
    {
        "language": ("ko", "en"),
        "detail": ("short", "normal", "detailed"),
    }
)
