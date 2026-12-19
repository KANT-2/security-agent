"""How a failed model call is read, for every automatic job that calls a model (#66, #78)."""

import json

from langchain_core.exceptions import ContextOverflowError, ModelInvalidRequestError
from pydantic import ValidationError

# Errors a provider gives because of the request itself: an invalid request (HTTP 400) or an
# input over the model's context. They count as failures of the input (12/16, #90).
# LangChain's Anthropic, OpenAI and Google integrations raise these classes.
REQUEST_ERRORS = (ModelInvalidRequestError, ContextOverflowError)

# Google gives HTTP 400 for some problems of the account as well, such as a wrong or expired
# API key (ErrorInfo reason API_KEY_INVALID) or the free tier in a region without it (status
# FAILED_PRECONDITION). These are not the request's fault. The googleapis.com domain of
# ErrorInfo belongs to Google's service infrastructure: its reasons
# (google/api/error_reason.proto) are all about the key, the project, billing, quota or policy.
_ACCOUNT_STATUSES = frozenset({"FAILED_PRECONDITION"})
_ACCOUNT_DOMAIN = "googleapis.com"

# Providers whose max_retries counts every attempt, the first one included. langchain-google-genai
# passes it to the Google SDK as the number of attempts, and 0 there means the SDK's default of
# five more. Our max_retries counts the calls after the first, as Anthropic and OpenAI do.
_RETRIES_COUNT_THE_FIRST = frozenset({"google_genai"})


def retries_setting(spec: str, max_retries: int) -> int:
    """The max_retries to give the provider of `spec` for `max_retries` calls after the first."""
    first = spec.partition(":")[0] in _RETRIES_COUNT_THE_FIRST
    return max_retries + 1 if first else max_retries


def arguments_not_an_object(error: BaseException | None) -> str | None:
    """The tool call arguments, as JSON, when the model sent valid JSON that is not an object.

    LangChain's OpenAI integration builds the reply inside the call, and AIMessage refuses such
    arguments there. So the reply never comes back, only this error. It is the model's answer
    in the wrong shape, not a fault of the provider. Its tokens are not known.
    """
    if not isinstance(error, ValidationError):
        return None
    problems = error.errors()
    if not problems or not all(
        problem["loc"][:1] == ("tool_calls",) and problem["loc"][-1:] == ("args",)
        for problem in problems
    ):
        return None
    calls = [{"args": problem["input"]} for problem in problems]
    return json.dumps(calls, ensure_ascii=False, default=str)


def caused_by_request(error: BaseException | None) -> bool:
    """Whether the provider refused the request itself, not the account behind it."""
    if not isinstance(error, REQUEST_ERRORS):
        return False
    return not any(_about_the_account(e) for e in (error, error.__cause__) if e is not None)


def _about_the_account(error: BaseException) -> bool:
    """Whether a Google error (google.genai's APIError) is about the account, not the request.

    LangChain's Google integration keeps Google's error as the cause of its own.
    """
    if getattr(error, "status", None) in _ACCOUNT_STATUSES:
        return True
    body = getattr(error, "details", None)
    if isinstance(body, dict) and isinstance(body.get("error"), dict):
        body = body["error"]
    details = body.get("details") if isinstance(body, dict) else None
    return isinstance(details, list) and any(
        isinstance(detail, dict)
        and str(detail.get("@type", "")).endswith("google.rpc.ErrorInfo")
        and detail.get("domain") == _ACCOUNT_DOMAIN
        for detail in details
    )
