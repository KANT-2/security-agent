"""LangSmith tracing settings (SEC-05)."""

import re
from typing import Any

import langsmith
from langsmith import Client
from langsmith.utils import tracing_is_enabled

# The exception's class name at the start of a run's error: LangSmith stores `repr(error)`
# followed by its traceback.
_ERROR_TYPE = re.compile(r"[A-Za-z_][\w.]*")


def configure_tracing() -> None:
    """Give LangChain a LangSmith client that keeps only the type of each error (SEC-05).

    LANGSMITH_HIDE_INPUTS and LANGSMITH_HIDE_OUTPUTS hide the bodies of runs, but not their
    errors, and an error message may hold a server address or a file's contents. Call it once at
    start, after the settings are read. With tracing off nothing is created, so nothing connects
    to LangSmith.
    """
    if tracing_is_enabled():
        langsmith.configure(client=tracing_client())


def tracing_client(**kwargs: Any) -> Client:
    """A LangSmith client whose runs keep only the type of their errors."""
    return Client(anonymizer=hide_error, **kwargs)


def hide_error(payload: dict[str, Any]) -> dict[str, Any]:
    """Replace a run's error with the type of the exception, and leave anything else as it is.

    LangSmith passes a run's error as {"error": text}. It also passes the inputs, outputs and
    metadata of runs that are not hidden; those stay as they are, so turning the hiding off for
    debugging still shows them.
    """
    if set(payload) != {"error"} or not isinstance(payload["error"], str):
        return payload
    match = _ERROR_TYPE.match(payload["error"])
    return {"error": match.group(0) if match else "Error"}
