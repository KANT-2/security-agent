"""What reaches LangSmith when tracing is on (SEC-05)."""

import re
from typing import Any

import langsmith
from langsmith.utils import get_env_var, tracing_is_enabled

# The error LangSmith sends is the exception's repr and its traceback (langchain_core's tracer).
ERROR_TYPE = re.compile(r"[A-Za-z_][A-Za-z0-9_.]*(?=\()")


def configure_tracing() -> None:
    """Have every trace hide inputs, outputs and the text of errors. Nothing while tracing is off.

    Inputs and outputs are hidden unless LANGSMITH_HIDE_INPUTS or LANGSMITH_HIDE_OUTPUTS is set to
    false, as a user may do to debug: left unset, they are hidden too. Error messages may hold an
    address or what a file said, and LangSmith sends them whatever those settings say, so only
    the error's type is sent.
    """
    if not tracing_is_enabled():
        return
    langsmith.configure(client=tracing_client())


def tracing_client(**options: Any) -> langsmith.Client:
    """The client traces are sent with. `options` go to langsmith.Client, as tests need."""
    return langsmith.Client(
        hide_inputs=get_env_var("HIDE_INPUTS", default="true").lower() != "false",
        hide_outputs=get_env_var("HIDE_OUTPUTS", default="true").lower() != "false",
        anonymizer=error_type_only,
        **options,
    )


def error_type_only(data: dict[str, Any]) -> dict[str, Any]:
    """Keep only the type of a run's error. Inputs and outputs the user chose to see pass as they are.

    LangSmith hands this the error as {"error": text}, and hands it inputs and outputs too when
    they are not hidden.
    """
    if set(data) != {"error"} or not isinstance(data["error"], str):
        return data
    found = ERROR_TYPE.match(data["error"])
    return {"error": found.group() if found else "error"}
