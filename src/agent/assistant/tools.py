import asyncio
import json
from collections.abc import Awaitable, Sequence
from dataclasses import replace
from typing import Any

from langchain.tools import ToolRuntime, tool
from langchain_core.messages import AnyMessage, HumanMessage, ToolMessage
from langchain_core.tools import BaseTool, ToolException
from langgraph.types import interrupt

from agent.assistant.check_drafter import CheckDrafter
from agent.assistant.guide_book import GuideBook
from agent.assistant.task_context import CURRENT_TASK, TaskContext
from agent.assistant.visible_text import visible_text
from agent.checks import (
    Activation,
    ActivationState,
    Author,
    Check,
    CheckError,
    CheckStore,
)
from agent.probes import (
    BIND_MEANINGS,
    KERNEL_MEANINGS,
    NGINX_MEANINGS,
    SAMBA_MEANINGS,
    SSHD_ALIASES,
    TOMCAT_MEANINGS,
    FactCatalog,
    FactError,
    FactSpec,
    FactType,
)
from agent.remediation import Remediation, RemediationError, format_impact
from agent.results import ServerReport, format_report
from agent.scan import Scanner
from agent.servers import ServerError, ServerStore
from agent.users import PREFERENCE_CHOICES, PreferenceStore, UserError

# What the values of an entry mean, by its probe and key, where a name alone may mislead.
# The most of a vulnerability's description the model is given.
MOST_DESCRIBED = 4_000
MEANINGS = {
    "kernel": KERNEL_MEANINGS,
    "samba": SAMBA_MEANINGS,
    "nginx": NGINX_MEANINGS,
    "bind": BIND_MEANINGS,
    "tomcat": TOMCAT_MEANINGS,
}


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
    A rejected request ends the call as a failure with its reason (see failing).
    """
    drafter = CheckDrafter(facts, checks, scanner)

    @tool
    async def list_servers() -> list[str]:
        """List the names of the registered servers."""
        return [server.name for server in await asyncio.to_thread(servers.all)]

    @tool
    async def list_facts() -> list[dict[str, Any]]:
        """List the facts that checks may use, with the shape of their values. No values."""
        return [describe_fact(spec) for spec in await asyncio.to_thread(facts.all)]

    @tool(response_format="content_and_artifact")
    async def scan_server(server: str) -> tuple[str, ServerReport | None]:
        """Collect a registered server now, and report its vulnerabilities and active checks.

        If some files can be read only as root, the user is asked first.
        """
        return await _reported(_scan(server))

    @tool
    async def list_checks() -> list[dict[str, Any]]:
        """List the checks: the latest version of each, and the versions active on a server.

        Drafts are included. No verdicts.
        """
        return await asyncio.to_thread(_checks)

    @tool
    async def read_check(name: str, version: int | None = None) -> str:
        """Read the source, the examples and the vulnerabilities of a check. The latest version
        unless another is given. The examples are made up, not from a server. No verdicts.
        """
        return await answered(asyncio.to_thread(_read, name, version))

    @tool
    async def write_check(
        name: str,
        source: str,
        vulnerable_example: dict[str, Any],
        safe_example: dict[str, Any],
        advisories: list[str] | None = None,
    ) -> str:
        """Save a new version of a check, written in the check language, as a draft.

        A name has letters, digits, dots, hyphens and underscores, such as telnet-open.
        Each example is a made-up snapshot: {"facts": {name: value}}. The check must find the
        vulnerable example and pass the safe one.
        If the condition matters only with certain vulnerabilities, give their ids in advisories,
        such as ["CVE-2024-6387"]: the check then runs only on servers where matching finds one of
        them. Without ids it runs on every server it is activated on, patched ones too.
        This runs nothing on any server.
        """
        return await answered(
            _write(name, source, vulnerable_example, safe_example, advisories or ())
        )

    @tool(response_format="content_and_artifact")
    async def run_check(name: str, server: str) -> tuple[str, ServerReport | None]:
        """Run a check that is active on a registered server on the server's latest snapshot.

        This does not connect to the server. The verdict is of this check alone, not of the
        server. Drafts cannot be run: only administrators try them. A check for certain
        vulnerabilities is rejected where matching finds none of them.
        """
        return await _reported(_run(name, server))

    @tool
    async def request_activation(name: str, version: int) -> str:
        """Ask the administrator to activate a version of a check.

        The administrator tries it on a server, decides, and chooses the servers; you cannot.
        """
        return await answered(_request(name, version))

    @tool
    async def propose_fact(
        name: str,
        probe: str,
        subject: str,
        value_type: str,
        key: str = "",
        choices: list[str] | None = None,
        reason: str = "",
    ) -> str:
        """Propose a fact to collect from every server, for an administrator to accept or reject.

        It is not collected until accepted. Nothing inside a file can be proposed: only what a
        probe reads, such as a file's mode or a setting of sshd.
        """
        return await answered(_propose(name, probe, subject, value_type, key, choices, reason))

    def _checks() -> list[dict[str, Any]]:
        every = checks.all()
        latest = {check.name: check.version for check in every}
        listed = []
        for check in every:
            activation = checks.activation(check.name, check.version)
            if check.version == latest[check.name] or activation.state is ActivationState.ACTIVE:
                listed.append(_summary(check, activation))
        return listed

    def _read(name: str, version: int | None) -> str:
        # Never what administrators saw when they tried it (AGT-04).
        check = checks.get(name, version)
        found = _summary(check, checks.activation(check.name, check.version))
        found["source"] = check.source
        found["examples"] = [
            {"expected": str(example.expected), "facts": dict(example.snapshot.facts)}
            for example in checks.examples(check.name, check.version)
        ]
        return json.dumps(found, ensure_ascii=False, indent=1)

    async def _scan(server: str) -> ServerReport:
        [report] = await scanner.scan([server])
        if requests := await asyncio.to_thread(scanner.root_requests, report.server):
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

    async def _write(
        name: str, source: str, vulnerable: Any, safe: Any, advisories: Sequence[str]
    ) -> str:
        # Recorded with the user of the turn, whom the model cannot choose (#57).
        task = CURRENT_TASK.get()
        saved = await drafter.save(
            name, source, vulnerable, safe, advisories, actor=task.user if task else None
        )
        return f"Saved {saved.name} version {saved.version} as a draft"

    async def _run(name: str, server: str) -> ServerReport:
        # Never a draft: verdicts of drafts, run again and again, would spell out a snapshot's
        # values to the model (AGT-04).
        return await asyncio.to_thread(
            lambda: scanner.check_report(checks.active(name, servers.get(server).name), server)
        )

    async def _request(name: str, version: int) -> str:
        # The version is fixed by the caller: on resume this runs again, and the latest version
        # may then be another one than the administrator saw.
        check = await asyncio.to_thread(checks.get, name, version)
        if check.author is not Author.MODEL:
            return f"{name} was written by an administrator and needs no activation"
        interrupt(
            {
                "type": "activation",
                "check": check.name,
                "version": check.version,
                "source": check.source,
            }
        )
        # The answer is ignored: the decision is read from the store (SRV-04, SEC-06).
        activation = await asyncio.to_thread(checks.activation, name, check.version)
        return f"{check.name} version {check.version}: {activation}"

    async def _propose(
        name: str,
        probe: str,
        subject: str,
        value_type: str,
        key: str,
        choices: list[str] | None,
        reason: str,
    ) -> str:
        spec = FactSpec(
            name, probe, subject, fact_type(value_type), key, tuple(choices or ()), reason=reason
        )
        await asyncio.to_thread(facts.propose, spec)
        return f"Proposed {name}. An administrator will decide on it."

    return failing(
        [
            list_servers,
            list_facts,
            scan_server,
            list_checks,
            read_check,
            write_check,
            run_check,
            request_activation,
            propose_fact,
        ]
    )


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
            raise ToolException("Rejected: settings are saved only for a signed-in user")
        if has_tool_result_in_user_turn(runtime.state["messages"]):
            raise ToolException("Rejected: settings cannot be saved after reading tool results")
        try:
            await asyncio.to_thread(preferences.set, context.user, key, value)
        except UserError as error:
            raise ToolException(f"Rejected: {error}") from None
        # The next model call of this turn already follows the new setting.
        context.preferences[key] = value
        return f"Saved {key}={value}"

    [saving] = failing([remember_preference])
    return saving


def remediation_tools(remediation: Remediation) -> list[BaseTool]:
    """The tools that read what fixing a vulnerability takes (#62).

    They only read stored findings and snapshots, and make text: none runs, installs, upgrades
    or restarts anything (AGT-02, SEC-01). A server is named by its registered name and checked
    with ServerStore.get (SEC-02). Results hold registered names, never addresses or file
    contents (SEC-04). The runbook's commands are made by code; the model passes them on as they
    are and explains them itself, so no other model is called here.
    """

    @tool
    async def explain_impact(advisory_id: str) -> str:
        """Show why something is vulnerable, in the vulnerability data's words, and which registered
        servers it affects and what each needs: package, versions, fix status, restart or reboot,
        and what could not be told, with the servers it is not known for.

        Takes a CVE or an OSV id. This reads stored results and changes nothing.
        """
        try:
            # In a thread: the web server answers everybody else meanwhile.
            impact = await asyncio.to_thread(remediation.impact, advisory_id)
            why = (await asyncio.to_thread(remediation.about, advisory_id)).plain
        except RemediationError as error:
            raise ToolException(f"Rejected: {error}") from None
        said = visible_text(why[:MOST_DESCRIBED]) or "nothing: do not make up a reason"
        return f"{format_impact(impact)}\n\nWhat the vulnerability data says of it:\n{said}"

    @tool
    async def get_runbook(advisory_id: str, server: str) -> str:
        """Get the runbook an administrator follows to fix a vulnerability on a registered server.

        It holds the commands to upgrade, restart, verify and roll back, as Markdown. Nothing is
        run: the administrator runs them.
        """
        try:
            # Kept upgrade tests only: a conversation starts no container (#137).
            [runbook] = await asyncio.to_thread(
                remediation.runbooks_for, advisory_id, server, simulate=False
            )
        except (RemediationError, ServerError) as error:
            raise ToolException(f"Rejected: {error}") from None
        return runbook.markdown()

    return failing([explain_impact, get_runbook])


def fix_list_tool(remediation: Remediation, server: str) -> BaseTool:
    """The tool that tells a remediation conversation what is left to fix on its server (REM-01).

    It takes no server, so it tells of no other, and only reads stored findings, as the runbooks
    do. Without it the conversation would have to ask the administrator for an id.
    """

    @tool
    async def list_fixes(search: str = "") -> str:
        """List what is left to fix on this conversation's server, by package, from its last
        results: versions, how many vulnerabilities, and the id to get the runbook with.

        search keeps packages or ids that have it in their name; "kernel" finds the kernel.
        """
        try:
            return await asyncio.to_thread(remediation.fixes_of, server, search)
        except ServerError as error:
            raise ToolException(f"Rejected: {error}") from None

    [listing] = failing([list_fixes])
    return listing


def guide_tool(guides: GuideBook) -> BaseTool:
    """The tool that reads a guide to using this product (#113).

    It only reads text deployed with the code, chosen by name from the guides in the system
    prompt; a name is never a path. It registers nothing and reads no key (SRV-04, AGT-04).
    """

    @tool
    async def read_guide(name: str) -> str:
        """Read a guide to how administrators do something in this product, by its name."""
        guide = guides.get(name)
        if guide is None:
            known = ", ".join(guides.descriptions()) or "none"
            raise ToolException(f"Rejected: No guide is named {name!r}. The guides: {known}")
        return guide.body

    [reading] = failing([read_guide])
    return reading


def _summary(check: Check, activation: Activation) -> dict[str, Any]:
    """A version of a check as the model sees it in a list."""
    return {
        "name": check.name,
        "version": check.version,
        "written_by": str(check.author),
        "state": str(activation),
        "advisories": list(check.advisories),
    }


def describe_fact(spec: FactSpec) -> dict[str, Any]:
    """A fact as the model sees it. The shape is `value_type`, as propose_fact names it.

    Not `type`: LangChain takes a list of dicts whose `type` is "text" for content blocks, so a
    catalog of TEXT facts alone would reach the model as text blocks with no text.
    """
    described: dict[str, Any] = {"name": spec.name, "value_type": spec.type, "many": spec.many}
    if spec.choices:
        # A name the probe replaces is never collected, so comparing with it would find nothing.
        replaced = SSHD_ALIASES.get(spec.key, {}) if spec.probe == "sshd" else {}
        described["choices"] = [c for c in spec.choices if replaced.get(c) not in spec.choices]
    if spec.octal:
        described["meaning"] = "permission bits as a number: 0o640 is 416"
    if meaning := MEANINGS.get(spec.probe, {}).get(spec.key):
        described["meaning"] = meaning
    return described


def fact_type(value_type: str) -> FactType:
    try:
        return FactType(value_type)
    except ValueError:
        known = ", ".join(FactType)
        raise FactError(f"Unknown value type {value_type!r}. Use one of: {known}") from None


def failing(tools: list[BaseTool]) -> list[BaseTool]:
    """Let each tool end a call as a failure when it raises a ToolException.

    The result then has status "error" and the exception's text, such as "Rejected: Unknown
    server", so the model and the screen can tell a rejection from a result (ToolOutcome).
    """
    for each in tools:
        each.handle_tool_error = True
    return tools


async def answered(work: Awaitable[str]) -> str:
    """Tell the model about rejected requests as failed calls, instead of ending the turn."""
    try:
        return await work
    except (ServerError, CheckError, FactError) as error:
        raise ToolException(f"Rejected: {error}") from None


async def _reported(work: Awaitable[ServerReport]) -> tuple[str, ServerReport | None]:
    """The text of a report for the model, and the report itself for the reply (AGT-03).

    The model reads what is suppressed and until when, but not why or by whom: an administrator
    wrote that for the people here (SEC-04). A rejected request fails the call, as in answered.
    """
    try:
        report = await work
    except (ServerError, CheckError, FactError) as error:
        raise ToolException(f"Rejected: {error}") from None
    told = tuple(replace(each, reason="", suppressed_by="") for each in report.suppressed)
    text = await asyncio.to_thread(format_report, replace(report, suppressed=told))
    return text, report
