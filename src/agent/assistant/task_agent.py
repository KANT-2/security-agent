import json
import logging
from collections.abc import Sequence
from html import escape
from typing import Any
from uuid import uuid4

from langchain.agents import create_agent
from langchain.agents.structured_output import ProviderStrategy, StructuredOutputError
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.tools import BaseTool, StructuredTool
from pydantic import BaseModel, ValidationError

from agent.assistant.failure_kind import FailureKind
from agent.assistant.hook_error import HookError
from agent.assistant.hook_model import HookModel
from agent.assistant.model_failure_error import ModelFailureError
from agent.assistant.model_failure_middleware import ModelFailureMiddleware
from agent.assistant.prompt_builder import PromptBuilder
from agent.assistant.reasoning_effort_middleware import ReasoningEffortMiddleware
from agent.assistant.redaction_middleware import RedactionMiddleware
from agent.assistant.redactor import Redactor
from agent.assistant.registry import POST_HOOKS, PRE_HOOKS
from agent.assistant.system_prompt import TASK_SERVER
from agent.assistant.system_prompt_middleware import SystemPromptMiddleware
from agent.assistant.task_budget import TaskBudget
from agent.assistant.task_context import CURRENT_TASK, TaskContext
from agent.assistant.task_end import TaskEnd
from agent.assistant.task_outcome import TaskOutcome
from agent.assistant.task_result import TaskResult
from agent.assistant.task_result_kind import TaskResultKind
from agent.assistant.task_runner import TaskRunner
from agent.assistant.task_spec import TASK_TOOLS, TaskSpec
from agent.assistant.task_start import TaskStart
from agent.assistant.tool_result_middleware import ToolResultMiddleware
from agent.models import create_model, effort_settings

logger = logging.getLogger(__name__)

# The tool that carries the answer for a model without structured output. Its name is not one of
# the tools in TOOL_RULES, so it cannot be mistaken for one.
ANSWER_TOOL = "give_answer"
ANSWER_RULE = (
    f"Give the answer by calling {ANSWER_TOOL} once, when you are done. Nothing else you write "
    "is read."
)

_OUTCOMES = {
    TaskResultKind.ANSWER: TaskOutcome.ANSWER,
    TaskResultKind.INVALID: TaskOutcome.INVALID,
    TaskResultKind.REFUSAL: TaskOutcome.FAILED,
    TaskResultKind.ERROR: TaskOutcome.FAILED,
}


class TaskAgent:
    """Runs simple jobs with the model for automatic work, one TaskSpec at a time (#78).

    It uses the middleware of the conversation: the system prompt, redaction (SEC-04), tool
    results the model can tell apart (#112), the effort of the task and the failure check
    (MDL-04). Nothing is kept between runs: there is no checkpointer. Each run goes between the
    prehooks and posthooks of its task, so it is recorded in the run log (#45), and `budget` stops
    the runs once its tokens are used.

    The model sees no server name either (AGT-05): every registered address becomes TASK_SERVER.
    A name cannot be found in text for sure (a server may be called nginx), so the owner of a task
    builds its input from vulnerability data and the fact list only.

    `spec` is the model for automatic jobs, as '<provider>:<model ID>'. Without one every run is
    NO_MODEL and nothing is called; no other model is tried (MDL-01, MDL-04). A model that cannot
    be created, such as one whose provider has no API key, makes every run ERROR with the type of
    the error, so automatic work that needs no model goes on (AGT-05). So does `setup_error`, why
    the settings for the model cannot be used, which is then the detail. `timeout` (seconds) goes to
    the provider, which keeps its own retries. `tools` may hold only TASK_TOOLS, as AGT-04 allows
    no more, and a spec can use only these.

    The answer is checked by code. A model whose LangChain profile has structured output answers
    in that form. Any other model gets an answer tool it may call, not one it must call: some
    providers refuse a forced tool together with a reasoning effort. Then exactly one call with
    valid arguments is the answer, and anything else is INVALID. An invalid answer is not asked
    again.
    """

    def __init__(
        self,
        spec: str | None,
        tools: Sequence[BaseTool],
        redactor: Redactor,
        *,
        timeout: float | None = None,
        budget: TaskBudget | None = None,
        setup_error: str | None = None,
    ) -> None:
        if other := sorted(tool.name for tool in tools if tool.name not in TASK_TOOLS):
            raise ValueError(f"A task cannot have the tools: {', '.join(other)}")
        if timeout is not None and timeout <= 0:
            raise ValueError("The timeout must be more than 0 seconds")
        self.spec = spec
        self._tools = {tool.name: tool for tool in tools}
        self._redactor = redactor.replacing_with(TASK_SERVER)
        self._budget = budget
        self._model: BaseChatModel | None = None
        # Why the model could not be created, given as the result of every run.
        self._setup_error: TaskResult | None = None
        if setup_error is not None:
            self._setup_error = TaskResult(TaskResultKind.ERROR, detail=setup_error)
        elif spec is not None:
            try:
                self._model = create_model(spec, **({"timeout": timeout} if timeout else {}))
            except Exception as error:  # noqa: BLE001 - told by each run, not raised here.
                kind = type(error).__name__
                logger.warning("The task model could not be created (%s)", kind)
                self._setup_error = TaskResult(TaskResultKind.ERROR, detail=kind)

    async def run(self, spec: TaskSpec, input: str) -> TaskResult:
        """Run the task once on `input`.

        What goes wrong with the model, its tools or its setup becomes the result. Only a
        programming error is raised: a ValueError when `spec` names a tool this agent lacks.
        """
        if self.spec is None:
            return TaskResult(TaskResultKind.NO_MODEL)
        if self._setup_error is not None:
            return self._setup_error
        assert self._model is not None
        if missing := [name for name in spec.tools if name not in self._tools]:
            raise ValueError(f"The task agent has no tools: {', '.join(missing)}")
        [message] = self._redactor.redact([HumanMessage(_data(input))])
        start = TaskStart(
            spec.task, f"task-{uuid4()}", self.spec, self._redactor.redact_value(input)
        )
        effort = effort_settings(self.spec, self._model, spec.task)
        agent = self._agent(spec, effort)
        context = TaskContext()
        # The latest state of the run, so a failed run still counts the tokens it used.
        seen: dict[str, Any] = {}
        outcome: list[TaskResult] = []

        async def work() -> dict[str, Any]:
            async for values in agent.astream(
                {"messages": [message]}, context=context, stream_mode="values"
            ):
                seen.update(values)
            return seen

        async def finish(done: dict[str, Any] | None, error: Exception | None) -> TaskEnd:
            result = _failed(error) if error is not None else _read(spec, done or {})
            outcome.append(result)
            replies = [m for m in seen.get("messages", []) if isinstance(m, AIMessage)]
            usage = [m.usage_metadata for m in replies if m.usage_metadata]
            return TaskEnd(
                start,
                _OUTCOMES[result.kind],
                tools=tuple(call["name"] for m in replies for call in m.tool_calls),
                input_tokens=sum(u["input_tokens"] for u in usage) + context.input_tokens,
                output_tokens=sum(u["output_tokens"] for u in usage) + context.output_tokens,
                failure=error.kind if isinstance(error, ModelFailureError) else None,
                error=result.detail if result.kind is TaskResultKind.ERROR else "",
            )

        budget = (self._budget,) if self._budget else ()
        runner = TaskRunner(
            (*PRE_HOOKS.get(spec.task, ()), *budget),
            (*POST_HOOKS.get(spec.task, ()), *budget),
            HookModel(self._model.bind(**effort), self._redactor),
        )
        task = CURRENT_TASK.set(context)
        try:
            end, done = await runner.run(start, work, finish)
        except HookError as error:
            # A required posthook failed, after the run was recorded.
            return TaskResult(TaskResultKind.ERROR, detail=type(error).__name__)
        except Exception as error:  # noqa: BLE001 - a run ends as a result, never as an error.
            # The work raised, and finish has turned its error into the result.
            return (
                outcome[-1]
                if outcome
                else TaskResult(TaskResultKind.ERROR, detail=type(error).__name__)
            )
        finally:
            CURRENT_TASK.reset(task)
        if done is None:
            return TaskResult(TaskResultKind.STOPPED, detail=end.stop_reason)
        return outcome[-1]

    def _agent(self, spec: TaskSpec, effort: dict[str, Any]) -> Any:
        assert self._model is not None
        tools = [self._tools[name] for name in spec.tools]
        instructions = spec.instructions
        response_format: ProviderStrategy[Any] | None = None
        offered = list(tools)
        if (self._model.profile or {}).get("structured_output"):
            response_format = ProviderStrategy(spec.answer)
        else:
            offered.append(_answer_tool(spec.answer))
            instructions = f"{instructions}\n\n{ANSWER_RULE}"
        return create_agent(
            self._model,
            offered,
            middleware=[
                SystemPromptMiddleware(PromptBuilder(tools, instructions)),
                RedactionMiddleware(self._redactor),
                ToolResultMiddleware(),
                ReasoningEffortMiddleware(effort),
                ModelFailureMiddleware(),
            ],
            response_format=response_format,
            context_schema=TaskContext,
        )


def _answer_tool(answer: type[BaseModel]) -> BaseTool:
    """The tool a model without structured output answers with. It ends the run when called."""

    async def give_answer(**_: Any) -> str:
        return "Answer received"

    return StructuredTool.from_function(
        coroutine=give_answer,
        name=ANSWER_TOOL,
        description="Give the answer of the task. Call it once, when you are done.",
        args_schema=answer,
        return_direct=True,
    )


def _read(spec: TaskSpec, state: dict[str, Any]) -> TaskResult:
    """The answer in the final state, or INVALID with what the model gave instead."""
    if (structured := state.get("structured_response")) is not None:
        return TaskResult(TaskResultKind.ANSWER, answer=structured)
    replies = [m for m in state.get("messages", []) if isinstance(m, AIMessage)]
    calls = [call for m in replies for call in m.tool_calls if call["name"] == ANSWER_TOOL]
    given = replies[-1].text if replies else ""
    if len(calls) != 1:
        return TaskResult(TaskResultKind.INVALID, detail=given)
    try:
        answer = spec.answer.model_validate(calls[0]["args"])
    except ValidationError:
        return TaskResult(TaskResultKind.INVALID, detail=given or json.dumps(calls[0]["args"]))
    return TaskResult(TaskResultKind.ANSWER, answer=answer)


def _failed(error: Exception) -> TaskResult:
    if isinstance(error, ModelFailureError):
        cause = error.__cause__
        if isinstance(cause, StructuredOutputError):
            # The provider answered, but its structured output did not fit the answer model.
            return TaskResult(TaskResultKind.INVALID, detail=cause.ai_message.text)
        if error.kind is FailureKind.REFUSAL:
            return TaskResult(TaskResultKind.REFUSAL, detail=error.reason)
        return TaskResult(TaskResultKind.ERROR, detail=type(cause or error).__name__)
    return TaskResult(TaskResultKind.ERROR, detail=type(error).__name__)


def _data(text: str) -> str:
    # Escaped, so the input cannot close the tag and pose as instructions (SEC-06).
    return f"<input>\n{escape(text, quote=False)}\n</input>"
