from typing import Any

from langchain.agents import create_agent
from langchain_core.messages import AIMessage, AnyMessage, HumanMessage
from langchain_core.runnables import RunnableConfig
from langchain_core.tools import BaseTool
from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.types import Command

from agent.assistant.compaction_middleware import CompactionMiddleware
from agent.assistant.hook_model import HookModel
from agent.assistant.model_failure_error import ModelFailureError
from agent.assistant.model_failure_middleware import ModelFailureMiddleware
from agent.assistant.prompt_builder import PromptBuilder
from agent.assistant.reasoning_effort_middleware import ReasoningEffortMiddleware
from agent.assistant.redaction_middleware import RedactionMiddleware
from agent.assistant.redactor import Redactor
from agent.assistant.registry import POST_HOOKS, PRE_HOOKS
from agent.assistant.reply import Reply
from agent.assistant.summarizer import Summarizer
from agent.assistant.system_prompt_middleware import SystemPromptMiddleware
from agent.assistant.task_context import CURRENT_TASK, TaskContext
from agent.assistant.task_end import TaskEnd
from agent.assistant.task_outcome import TaskOutcome
from agent.assistant.task_runner import TaskRunner
from agent.assistant.task_start import TaskStart
from agent.assistant.verdict_middleware import VerdictMiddleware
from agent.models import ModelTask, create_model, effort_settings


class Assistant:
    """Conversations with the model the user picked. There is no default model (MDL-01).

    To continue a conversation with another model, create an Assistant with the same checkpointer.
    Every method raises ModelFailureError if the model refuses or fails. Each turn runs between
    the prehooks and posthooks of the chat task (#45).
    """

    def __init__(
        self,
        model: str,
        tools: list[BaseTool],
        redactor: Redactor,
        checkpointer: BaseCheckpointSaver[Any],
    ) -> None:
        chat_model = create_model(model)
        effort = effort_settings(model, chat_model, ModelTask.CHAT)
        summary_effort = effort_settings(model, chat_model, ModelTask.SUMMARIZE)
        summarizer = Summarizer(HookModel(chat_model.bind(**summary_effort), redactor), redactor)
        self._model = model
        self._redactor = redactor
        self._agent = create_agent(
            chat_model,
            tools,
            # Redaction runs right after the prompt is built, so nothing after it sees an address
            # (SEC-04).
            middleware=[
                CompactionMiddleware(chat_model, summarizer.summarize),
                SystemPromptMiddleware(PromptBuilder(tools)),
                RedactionMiddleware(redactor),
                ReasoningEffortMiddleware(effort),
                ModelFailureMiddleware(),
                VerdictMiddleware(),
            ],
            checkpointer=checkpointer,
            context_schema=TaskContext,
        )
        self._runner = TaskRunner(
            PRE_HOOKS.get(ModelTask.CHAT, ()),
            POST_HOOKS.get(ModelTask.CHAT, ()),
            HookModel(chat_model.bind(**effort), redactor),
        )

    async def ask(self, thread_id: str, message: str) -> Reply:
        [redacted] = self._redactor.redact([HumanMessage(message)])
        return await self._run(thread_id, {"messages": [("user", message)]}, redacted.text)

    async def retry(self, thread_id: str) -> Reply:
        """Answer the last message again after a failure, usually with another model."""
        return await self._run(thread_id, None)

    async def resume(self, thread_id: str) -> Reply:
        """Continue after the administrator has decided on the activation requests (SRV-04).

        Every pending request is answered at once. The answer carries no decision: the tool reads
        it from the store.
        """
        config = self._config(thread_id)
        state = await self._agent.aget_state(config)
        answers = {pending.id: True for pending in state.interrupts}
        return await self._run(thread_id, Command(resume=answers))

    async def _run(self, thread_id: str, value: Any, message: str = "") -> Reply:
        config = self._config(thread_id)
        start = TaskStart(ModelTask.CHAT, thread_id, self._model, message)
        seen = {m.id for m in await self._messages(config)}
        context = TaskContext()

        async def work() -> dict[str, Any]:
            return await self._agent.ainvoke(value, config, context=context)

        async def finish(result: dict[str, Any] | None, error: Exception | None) -> TaskEnd:
            new = [m for m in await self._messages(config) if m.id not in seen]
            replies = [m for m in new if isinstance(m, AIMessage)]
            usage = [m.usage_metadata for m in replies if m.usage_metadata]
            model_failed = isinstance(error, ModelFailureError)
            if result is not None:
                interrupted = bool(result.get("__interrupt__"))
                outcome = TaskOutcome.ACTIVATION_REQUEST if interrupted else TaskOutcome.ANSWER
            else:
                outcome = TaskOutcome.FAILED
            return TaskEnd(
                start,
                outcome,
                tools=tuple(call["name"] for m in replies for call in m.tool_calls),
                reports=tuple(context.reports),
                # The context counts the calls outside the conversation: hooks and summaries.
                input_tokens=sum(u["input_tokens"] for u in usage) + context.input_tokens,
                output_tokens=sum(u["output_tokens"] for u in usage) + context.output_tokens,
                failure=error.kind if isinstance(error, ModelFailureError) else None,
                error=type(error).__name__ if error and not model_failed else "",
            )

        task = CURRENT_TASK.set(context)
        try:
            end, result = await self._runner.run(start, work, finish)
        finally:
            CURRENT_TASK.reset(task)
        if result is None:
            return Reply(stop_reason=end.stop_reason)
        if interrupts := result.get("__interrupt__"):
            requests = _in_call_order([pending.value for pending in interrupts], result["messages"])
            return Reply(activation_requests=requests, reports=end.reports)
        return Reply(result["messages"][-1].text, reports=end.reports)

    async def _messages(self, config: RunnableConfig) -> list[AnyMessage]:
        state = await self._agent.aget_state(config)
        return list(state.values.get("messages", []))

    @staticmethod
    def _config(thread_id: str) -> RunnableConfig:
        return {"configurable": {"thread_id": thread_id}}


def _in_call_order(
    requests: list[dict[str, Any]], messages: list[AnyMessage]
) -> tuple[dict[str, Any], ...]:
    """Activation requests in the order the model asked for them.

    Tool calls run at the same time, so the requests can come in any order.
    """
    asked = next(m for m in reversed(messages) if isinstance(m, AIMessage) and m.tool_calls)
    calls = [(c["args"].get("name"), c["args"].get("version")) for c in asked.tool_calls]

    def position(request: dict[str, Any]) -> int:
        key = (request["check"], request["version"])
        return calls.index(key) if key in calls else len(calls)

    return tuple(sorted(requests, key=position))
