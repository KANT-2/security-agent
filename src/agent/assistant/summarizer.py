from collections.abc import Sequence
from html import escape

from langchain_core.messages import AIMessage, AnyMessage, HumanMessage, SystemMessage
from langchain_core.messages.utils import get_buffer_string

from agent.assistant.hook_model import HookModel
from agent.assistant.redactor import Redactor
from agent.assistant.summary_prompt import SUMMARY_PROMPT
from agent.assistant.visible_text import visible_text


class Summarizer:
    """Writes the summary of a compacted conversation with the model the user chose (#51).

    SummarizationMiddleware would call its model directly, past our middleware. This goes through
    HookModel instead: the conversation is redacted (SEC-04), a refusal or error raises
    ModelFailureError and no other model is tried (MDL-01, MDL-04), and the usage is counted.
    """

    def __init__(self, model: HookModel, redactor: Redactor) -> None:
        self._model = model
        self._redactor = redactor

    async def summarize(self, messages: Sequence[AnyMessage]) -> str:
        # Escaped, so text from a server cannot close the tag and pose as instructions (SEC-06).
        # Hidden characters are replaced too (#171).
        conversation = escape(visible_text(get_buffer_string(list(messages))), quote=False)
        reply = await self._model(
            [
                SystemMessage(SUMMARY_PROMPT),
                HumanMessage(f"<conversation>\n{conversation}\n</conversation>"),
            ]
        )
        # The model saw no addresses, but redact what it wrote too before it is stored.
        [summary] = self._redactor.redact([AIMessage(reply.text)])
        return summary.text
