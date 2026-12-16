"""agent.scan loads no model code (AGT-03, OPS-01, #66)."""

import subprocess
import sys

# The storage brings in langchain_core through the LangGraph checkpointer (#46), which calls no
# model, so only the model registry, the assistant and the provider libraries are checked.
LOADED = """
import sys
import agent.scan
model_code = (
    "agent.models",
    "agent.assistant",
    "langchain_anthropic",
    "langchain_openai",
    "langchain_google_genai",
    "anthropic",
    "openai",
    "google.genai",
)
print(sorted(m for m in sys.modules if m.startswith(model_code)))
"""


def test_the_scan_loads_no_model_code():
    """Classification runs apart from the scan (#66). Building the app without model keys is
    covered in tests/test_application.py."""
    loaded = subprocess.run(
        [sys.executable, "-c", LOADED], check=False, capture_output=True, text=True
    )
    assert loaded.returncode == 0, loaded.stderr
    assert loaded.stdout.strip() == "[]"
