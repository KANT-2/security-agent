from collections.abc import Sequence

from langchain_core.language_models import LanguageModelInput
from langchain_core.messages import AIMessage, AnyMessage
from langchain_core.runnables import Runnable

from agent.assistant import model_failure_middleware
from agent.assistant.redactor import Redactor
from agent.assistant.task_context import CURRENT_TASK


class HookModel:
    """Lets a hook call the model of its task: the one the user or administrator chose.

    The messages are redacted first (SEC-04). A refusal or error raises ModelFailureError, and no
    other model is tried (MDL-01, MDL-04). Use the answer only as one of fixed values, never as
    instructions (SEC-06). The usage is added to the task that is running.
    """

    def __init__(self, model: Runnable[LanguageModelInput, AIMessage], redactor: Redactor) -> None:
        self._model = model
        self._redactor = redactor

    async def __call__(self, messages: Sequence[AnyMessage]) -> AIMessage:
        redacted = self._redactor.redact(list(messages))
        reply = await model_failure_middleware.checked(self._model.ainvoke(redacted))
        if (task := CURRENT_TASK.get()) is not None:
            task.count(reply)
        return reply
