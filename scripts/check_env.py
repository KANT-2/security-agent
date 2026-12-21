"""Check package versions, model, channel and database settings, and the LangSmith connection.

Never prints key values.
"""

import os
import sys
from importlib.metadata import version
from pathlib import Path

from dotenv import load_dotenv
from langsmith import Client
from langsmith.utils import LangSmithError

from agent.checks import Interpreter
from agent.models import PROVIDERS
from agent.notify import CHANNELS
from agent.settings import (
    classify_limit,
    database_url,
    new_since,
    production,
    task_model,
    task_timeout,
)
from agent.storage import Database, DatabaseError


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

    print("Check language")
    built = Interpreter().built
    print(f"  interpreter: {'ready' if built else 'not built, run lake build in check-language'}")

    print("Web page")
    try:
        signing_in = production()
    except ValueError as error:
        print(f"  {error}")
    else:
        print("  sign-in required" if signing_in else "  development mode: nobody signs in")

    print("Automatic tasks")
    try:
        model, timeout = task_model(), task_timeout()
    except ValueError as error:
        print(f"  {error}")
    else:
        print(
            f"  model: {model}"
            if model
            else "  VULN_AGENT_TASK_MODEL is not set: no model is asked"
        )
        print(f"  timeout: {timeout:g} seconds" if timeout else "  timeout: the provider's own")

    print("Classifying new vulnerabilities")
    for read in (new_since, classify_limit):
        try:
            value = read()
        except ValueError as error:
            print(f"  {error}")
        else:
            name = "new if published after" if read is new_since else "asked in one run"
            print(f"  {name}: {value}")

    print("Database")
    for name in ("DATABASE_URL", "DATABASE_OWNER_URL"):
        print(f"  {name}: {'set' if os.getenv(name) else 'not set'}")
    if os.getenv("DATABASE_URL"):
        try:
            with Database(database_url(), timeout=5):
                print("  connected as the app role")
        except DatabaseError as error:
            print(f"  {error}")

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
