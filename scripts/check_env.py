"""Check package versions, model and channel settings, and the LangSmith connection.

Never prints key values.
"""

import os
import sys
from importlib.metadata import version
from pathlib import Path

from dotenv import load_dotenv
from langsmith import Client
from langsmith.utils import LangSmithError

from agent.models import PROVIDERS
from agent.notify import CHANNELS


def main() -> int:
    load_dotenv(Path(__file__).resolve().parents[1] / ".env")

    print(f"Python {sys.version.split()[0]}")
    for package in ("langchain", "langgraph", "langsmith"):
        print(f"  {package} {version(package)}")

    for title, options in (("Model providers", PROVIDERS), ("Notification channels", CHANNELS)):
        print(title)
        for option in options.values():
            missing = option.missing_setting()
            state = f"{missing} is not set" if missing else f"ready, sends to: {option.destination}"
            print(f"  {option.label}: {state}")

    print("LangSmith")
    print(f"  tracing={os.getenv('LANGSMITH_TRACING', 'false')}")
    if not os.getenv("LANGSMITH_API_KEY"):
        print("  LANGSMITH_API_KEY is not set: skipping the connection check")
        return 0
    try:
        next(iter(Client().list_projects(limit=1)), None)
    except LangSmithError as error:
        print(f"  connection failed: {type(error).__name__}: {error}")
        return 1
    print("  connected")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
