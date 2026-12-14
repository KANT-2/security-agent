import os
from pathlib import Path

import pytest
from dotenv import dotenv_values

# Keep test runs from being sent to LangSmith.
os.environ["LANGSMITH_TRACING"] = "false"

SETTINGS = dotenv_values(Path(__file__).parents[1] / ".env.example")


@pytest.fixture(autouse=True)
def no_settings(monkeypatch):
    """Keep the developer's environment from changing results or exposing real keys to tests."""
    for name in SETTINGS:
        if not name.startswith("LANGSMITH_"):
            monkeypatch.delenv(name, raising=False)
