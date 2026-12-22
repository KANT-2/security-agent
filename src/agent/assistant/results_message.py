from collections.abc import Sequence
from html import escape

from langchain_core.messages import AnyMessage, HumanMessage

from agent.assistant.posted_result import PostedResult
from agent.assistant.visible_text import visible_text

# Marks the message that gives the model the results posted in a main conversation (WEB-02).
RESULTS_SOURCE = "posted_results"

RESULTS_START = (
    "Results posted in this conversation since the last message: from the scheduled scan, a scan"
    " an administrator started, or the classification of new vulnerabilities. Code wrote them, not"
    " the user; the verdicts are final (AGT-03)."
)


def results_message(results: Sequence[tuple[int, PostedResult]]) -> HumanMessage:
    """The message, put before the user's next one, that tells the model what was posted.

    Only the verdicts as code wrote them go in: the summary a model wrote for the user is left
    out, so text from vulnerability databases never comes back as the user's words (SEC-06).
    The ids of the results are kept, so the screen shows each result where the model read it.
    """
    # Escaped, so a package name from a server cannot close the tag, and with hidden characters
    # replaced (SEC-06, #171).
    blocks = "\n\n".join(
        f"<result>\n{escape(visible_text(result.text()), quote=False)}\n</result>"
        for _, result in results
    )
    return HumanMessage(
        f"{RESULTS_START}\n\n{blocks}",
        additional_kwargs={
            "lc_source": RESULTS_SOURCE,
            "result_ids": [result_id for result_id, _ in results],
        },
    )


def result_ids(message: AnyMessage) -> list[int] | None:
    """The ids of the results a message gave the model, or None if it is no such message."""
    if message.additional_kwargs.get("lc_source") != RESULTS_SOURCE:
        return None
    return [int(result_id) for result_id in message.additional_kwargs.get("result_ids", [])]
