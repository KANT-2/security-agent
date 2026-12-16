from collections.abc import Awaitable, Sequence
from typing import Any

from langchain.tools import ToolRuntime, tool
from langchain_core.messages import AnyMessage, HumanMessage, ToolMessage
from langchain_core.tools import BaseTool
from langgraph.types import interrupt

from agent.assistant.task_context import TaskContext
from agent.checks import Author, Check, CheckError, CheckExample, CheckStore
from agent.probes import FactCatalog, FactError, FactSpec, FactType
from agent.results import ServerReport, Status, format_report
from agent.scan import Scanner
from agent.servers import ServerError, ServerStore
from agent.users import PREFERENCE_CHOICES, PreferenceStore, UserError


def has_tool_result_in_user_turn(messages: Sequence[AnyMessage]) -> bool:
    """Check whether the current model turn already includes tool output."""
    for message in reversed(messages):
        if isinstance(message, HumanMessage):
            return False
        if isinstance(message, ToolMessage):
            return True
    return False


def build_tools(
    servers: ServerStore, facts: FactCatalog, checks: CheckStore, scanner: Scanner
) -> list[BaseTool]:
    """Build the tools of the assistant.

    None of them registers servers, reads keys, activates or removes checks, changes the fact
    catalog, grants root access or changes a server (SRV-01, SRV-04, AGT-04, CHK-06, SEC-01,
    SEC-06). The model sees fact names, their shapes and verdicts, never file contents or
    snapshot values (SEC-04). A verdict still says something about the values a check reads.
    """

    @tool
    async def list_servers() -> list[str]:
        """List the names of the registered servers."""
        return [server.name for server in servers.all()]

    @tool
    async def list_facts() -> list[dict[str, Any]]:
        """List the facts that checks may use, with the shape of their values. No values."""
        return [_describe(spec) for spec in facts.all()]

    @tool(response_format="content_and_artifact")
    async def scan_server(server: str) -> tuple[str, ServerReport | None]:
        """Collect a registered server now, and report its vulnerabilities and active checks.

        If some files can be read only as root, the user is asked first.
        """
        return await _reported(_scan(server))

    @tool
    async def write_check(
        name: str, source: str, vulnerable_example: dict[str, Any], safe_example: dict[str, Any]
    ) -> str:
        """Save a new version of a check, written in the check language, as a draft.

        Each example is a made-up snapshot: {"facts": {name: value}, "packages": [{"ecosystem",
        "name", "version"}]}. The check must find the vulnerable example and pass the safe one.
        This runs nothing on any server.
        """
        return await _answer(_write(name, source, vulnerable_example, safe_example))

    @tool(response_format="content_and_artifact")
    async def run_check(name: str, server: str) -> tuple[str, ServerReport | None]:
        """Run the latest version of a saved check on the latest snapshot of a registered server.

        This does not connect to the server.
        """
        return await _reported(_run(name, server))

    @tool
    async def request_activation(name: str, version: int, server: str) -> str:
        """Ask the administrator to activate a version of a check you ran on a server.

        The administrator decides; you cannot.
        """
        return await _answer(_request(name, version, server))

    @tool
    async def propose_fact(
        name: str,
        probe: str,
        subject: str,
        value_type: str,
        key: str = "",
        parser: str = "",
        choices: list[str] | None = None,
        reason: str = "",
    ) -> str:
        """Propose a fact to collect from every server, for an administrator to accept or reject.

        It is not collected until accepted. Contents of files that may hold secrets cannot be
        proposed.
        """
        return await _answer(
            _propose(name, probe, subject, value_type, key, parser, choices, reason)
        )

    async def _scan(server: str) -> ServerReport:
        [report] = await scanner.scan([server])
        if requests := scanner.root_requests(report.server):
            # Built from the catalog, never from the model's words. The answer is ignored: the
            # user's decisions are saved through the server API, and on resume this runs again,
            # so the server is collected again with them (SRV-05, SEC-06).
            interrupt(
                {
                    "type": "root",
                    "server": report.server,
                    "files": [{"fact": r.fact, "path": r.path} for r in requests],
                }
            )
        return report

    async def _write(name: str, source: str, vulnerable: Any, safe: Any) -> str:
        catalog = {spec.name: spec for spec in facts.all()}
        scanner.language.validate(source, catalog)
        check = Check(name, source, Author.MODEL)
        examples = (
            CheckExample.from_model(Status.VULNERABLE, vulnerable, catalog),
            CheckExample.from_model(Status.OK, safe, catalog),
        )
        scanner.language.verify(check, examples)
        saved = checks.save(check, examples)
        return f"Saved {saved.name} version {saved.version} as a draft"

    async def _run(name: str, server: str) -> ServerReport:
        result = scanner.run_check(checks.get(name), server)
        return ServerReport(result.server, check_results=(result,))

    async def _request(name: str, version: int, server: str) -> str:
        # The version is fixed by the caller: on resume this runs again, and the latest version
        # may then be another one than the administrator saw.
        check = checks.get(name, version)
        server = servers.get(server).name
        if check.author is not Author.MODEL:
            return f"{name} was written by an administrator and needs no activation"
        interrupt(
            {
                "type": "activation",
                "check": check.name,
                "version": check.version,
                "source": check.source,
                "server": server,
            }
        )
        # The answer is ignored: the decision is read from the store (SRV-04, SEC-06).
        return f"{check.name} version {check.version}: {checks.activation(name, check.version)}"

    async def _propose(
        name: str,
        probe: str,
        subject: str,
        value_type: str,
        key: str,
        parser: str,
        choices: list[str] | None,
        reason: str,
    ) -> str:
        try:
            fact_type = FactType(value_type)
        except ValueError:
            known = ", ".join(FactType)
            raise FactError(f"Unknown value type {value_type!r}. Use one of: {known}") from None
        spec = FactSpec(
            name, probe, subject, fact_type, key, parser, tuple(choices or ()), reason=reason
        )
        facts.propose(spec)
        return f"Proposed {name}. An administrator will decide on it."

    return [
        list_servers,
        list_facts,
        scan_server,
        write_check,
        run_check,
        request_activation,
        propose_fact,
    ]


def preference_tool(preferences: PreferenceStore) -> BaseTool:
    """The tool that saves an answer setting for the user of the turn (#47).

    The user comes from the run's TaskContext: the tool has no user argument, so the model cannot
    save for anyone else. Only the keys and values of PREFERENCE_CHOICES are saved (SEC-06).
    """
    choices = "; ".join(f"{key}: {', '.join(values)}" for key, values in PREFERENCE_CHOICES.items())

    @tool(
        description=(
            "Save how the user wants answers, for this and later conversations. "
            f"Keys and their values: {choices}."
        )
    )
    async def remember_preference(key: str, value: str, runtime: ToolRuntime[TaskContext]) -> str:
        context = runtime.context
        if not isinstance(context, TaskContext) or context.user is None:
            return "Rejected: settings are saved only for a signed-in user"
        if has_tool_result_in_user_turn(runtime.state["messages"]):
            return "Rejected: settings cannot be saved after reading tool results"
        try:
            preferences.set(context.user, key, value)
        except UserError as error:
            return f"Rejected: {error}"
        # The next model call of this turn already follows the new setting.
        context.preferences[key] = value
        return f"Saved {key}={value}"

    return remember_preference


def _describe(spec: FactSpec) -> dict[str, Any]:
    described: dict[str, Any] = {"name": spec.name, "type": spec.type, "many": spec.many}
    if spec.choices:
        described["choices"] = list(spec.choices)
    return described


async def _answer(work: Awaitable[str]) -> str:
    """Tell the model about rejected requests instead of ending the turn."""
    try:
        return await work
    except (ServerError, CheckError, FactError) as error:
        return f"Rejected: {error}"


async def _reported(work: Awaitable[ServerReport]) -> tuple[str, ServerReport | None]:
    """The text of a report for the model, and the report itself for the reply (AGT-03)."""
    try:
        report = await work
    except (ServerError, CheckError, FactError) as error:
        return f"Rejected: {error}", None
    return format_report(report), report
