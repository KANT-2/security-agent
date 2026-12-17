from collections.abc import Sequence
from datetime import UTC, datetime
from time import monotonic

from langchain_core.language_models import LanguageModelInput
from langchain_core.messages import AIMessage, AnyMessage
from langchain_core.runnables import Runnable

from agent.assistant import model_failure_middleware
from agent.assistant.model_call_outcome import ModelCallOutcome
from agent.assistant.model_call_timing import ModelCallTiming
from agent.assistant.redactor import Redactor
from agent.assistant.task_context import CURRENT_TASK
from agent.models import ModelTask, ReasoningEffort


class HookModel:
    """Lets a hook call the model of its task: the one the user or administrator chose.

    The messages are redacted first (SEC-04). A refusal or error raises ModelFailureError, and no
    other model is tried (MDL-01, MDL-04). Use the answer only as one of fixed values, never as
    instructions (SEC-06). The usage is added to the task that is running, and each call is
    measured for its record under `task`, at `effort` if one is sent (#69).
    """

    def __init__(
        self,
        model: Runnable[LanguageModelInput, AIMessage],
        redactor: Redactor,
        *,
        task: ModelTask = ModelTask.CHAT,
        effort: ReasoningEffort | None = None,
    ) -> None:
        self._model = model
        self._redactor = redactor
        self._task = task
        self._effort = effort

    async def __call__(self, messages: Sequence[AnyMessage]) -> AIMessage:
        redacted = self._redactor.redact(list(messages))
        at, started = datetime.now(UTC), monotonic()
        try:
            reply = await model_failure_middleware.checked(self._model.ainvoke(redacted))
        except Exception as error:
            self._measure(at, started, ModelCallOutcome.of(error))
            raise
        self._measure(at, started, ModelCallOutcome.ANSWER, reply)
        if (task := CURRENT_TASK.get()) is not None:
            task.count(reply)
        return reply

    def _measure(
        self,
        at: datetime,
        started: float,
        outcome: ModelCallOutcome,
        reply: AIMessage | None = None,
    ) -> None:
        if (task := CURRENT_TASK.get()) is None:
            return
        usage = (reply.usage_metadata if reply is not None else None) or {}
        task.model_calls.append(
            ModelCallTiming(
                at,
                self._task,
                round((monotonic() - started) * 1000),
                outcome,
                usage.get("input_tokens", 0),
                usage.get("output_tokens", 0),
                self._effort,
            )
        )
