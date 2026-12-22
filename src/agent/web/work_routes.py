from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal

from fastapi import APIRouter, Depends
from starlette.concurrency import run_in_threadpool

from agent.application import Application
from agent.assistant import NO_MODEL, SAFETY_CLAIM, visible_text
from agent.remediation import (
    MOST_SENT,
    NOT_IN_CONVERSATION,
    Impact,
    PackageFix,
    RemediationError,
    Runbook,
    RunbookCommand,
    RunbookStep,
    ServerImpact,
    Simulation,
    SimulationOutcome,
    WorkCommand,
    WorkCommandState,
    has_long_gap,
    runbook_commands,
    unusual_characters,
)
from agent.results import FixStatus, exposure_rank
from agent.users import User
from agent.web.affected_server import AffectedServer
from agent.web.package_fix_view import PackageFixView
from agent.web.page_access import PageAccess
from agent.web.page_error import PageError
from agent.web.passphrase_form import PassphraseForm
from agent.web.runbook_command_form import RunbookCommandForm
from agent.web.runbook_command_view import RunbookCommandView
from agent.web.runbook_effect import RunbookEffect
from agent.web.runbook_explanation import RunbookExplanation
from agent.web.runbook_explanation_form import RunbookExplanationForm
from agent.web.runbook_list import RunbookList
from agent.web.runbook_step_view import RunbookStepView
from agent.web.runbook_target import RunbookTarget
from agent.web.runbook_together import RunbookTogether
from agent.web.runbook_view import RunbookView
from agent.web.server_fixes import ServerFixes
from agent.web.work_account_form import WorkAccountForm
from agent.web.work_account_summary import WorkAccountSummary
from agent.web.work_command_summary import WorkCommandSummary
from agent.web.work_output_form import WorkOutputForm
from agent.web.work_output_text import WorkOutputText

NO_ADMIN = "There is no administrator yet. Make one with: vuln-agent user create-admin LOGIN"
# When a command that still runs is pointed out.
OVERDUE = timedelta(minutes=30)
_WHY: dict[str, Literal["no_model", "safety_claim"]] = {
    NO_MODEL: "no_model",
    SAFETY_CLAIM: "safety_claim",
}


def work_router(application: Application, access: PageAccess | None = None) -> APIRouter:
    """Work accounts, and deciding on the commands proposed for servers (REM-01).

    These are administrators' decisions, each recorded with who made it: no tool of the model
    reaches them, and resuming a conversation does not stand for them (SEC-06). No route takes a
    command from the browser: it names one that was proposed, whose text cannot change, and that
    text is what runs. A runbook's command is named by its place and made by code again, and goes
    through the same approval, without a model. Without `access` the page is in development, where the first administrator
    decides; without one, nobody does.
    """
    page = access or PageAccess(application, production=False)
    router = APIRouter(prefix="/api", tags=["work"])
    runner = application.work

    def actor(user: Annotated[User | None, Depends(page.admin)]) -> int:
        if user is None:
            raise PageError(403, NO_ADMIN, code="no_admin")
        return user.id

    Actor = Annotated[int, Depends(actor)]

    def account(server: str, admin: int) -> WorkAccountSummary:
        name = application.servers.get(server).name
        found = application.work_accounts.find(name)
        if found is None:
            return WorkAccountSummary()
        return WorkAccountSummary(
            user=found.user,
            authorized_key=application.keys.authorized_key(found.key_path),
            unlocked=application.work_keys.get(name, actor=admin) is not None,
        )

    def summary(command: WorkCommand) -> WorkCommandSummary:
        decider = command.decided_by
        running = command.state is WorkCommandState.RUNNING and command.decided_at is not None
        return WorkCommandSummary(
            id=command.id,
            server=command.server,
            account=command.account,
            command=command.command,
            reason=command.reason,
            proposed_at=command.proposed_at,
            state=command.state,
            unusual=unusual_characters(command.command),
            long_gap=has_long_gap(command.command),
            overdue=running and datetime.now(UTC) - command.decided_at > OVERDUE,
            decided_by=None if decider is None else application.users.get(decider).login,
            decided_at=command.decided_at,
            exit_code=command.exit_code,
            ended_at=command.ended_at,
            from_runbook=command.from_runbook,
        )

    def runbook(server: str, advisory_id: str) -> Runbook:
        # Simulating an upgrade takes minutes: only what was tested before is used (#137).
        return application.remediation.fix(advisory_id, server)[1]

    def latest(
        command: RunbookCommand, book: Runbook, past: list[WorkCommand]
    ) -> WorkCommand | None:
        reason = command.reason(book.advisory_id)
        for one in past:
            if one.from_runbook and (one.command, one.reason) == (command.text, reason):
                return one
        return None

    @router.get("/servers/{name}/work-account")
    def read_account(name: str, admin: Actor) -> WorkAccountSummary:
        return account(name, admin)

    @router.post("/servers/{name}/work-account", status_code=201)
    def add_account(name: str, form: WorkAccountForm, admin: Actor) -> WorkAccountSummary:
        """Register the work account with a key the agent makes and locks with the passphrase.

        The answer carries the public line to authorize. The passphrase is kept nowhere: if it is
        lost, the account is registered again with a new key.
        """
        form.check()
        application.add_work_account(
            name, form.user, form.passphrase.get_secret_value(), actor=admin
        )
        return account(name, admin)

    @router.delete("/servers/{name}/work-account", status_code=204)
    def remove_account(name: str, admin: Actor) -> None:
        """Forget the work account and delete its key. Commands waiting for it cannot run."""
        application.remove_work_account(name, actor=admin)

    @router.post("/servers/{name}/work-account/unlock")
    def unlock(name: str, form: PassphraseForm, admin: Actor) -> WorkAccountSummary:
        """Open the key for this administrator, in memory, for an hour."""
        found = application.work_accounts.get(name)
        application.work_keys.unlock(
            name, found.key_path, form.passphrase.get_secret_value(), actor=admin
        )
        return account(name, admin)

    @router.post("/servers/{name}/work-account/lock")
    async def lock(name: str, admin: Actor) -> WorkAccountSummary:
        """Forget the open key, and end the shells this administrator opened with it (REM-02)."""
        application.work_keys.lock(name, actor=admin)
        await application.terminals.close_all(name, actor=admin)
        return await run_in_threadpool(account, name, admin)

    @router.get("/servers/{name}/runbooks")
    def list_runbooks(name: str, admin: Actor) -> RunbookList:
        """The server's unresolved vulnerabilities, from stored findings: it is not connected to."""
        impacts, unsettled = application.remediation.of_server(name)
        return RunbookList(
            vulnerabilities=[
                RunbookTarget(
                    advisory_id=impact.advisory_id,
                    records=list(impact.records),
                    packages=sorted({found.package for found in impact.servers}),
                    malicious=impact.malicious,
                    fixable=impact.fixable,
                    suppressed=all(found.suppressed for found in impact.servers),
                    severity=impact.severity,
                    exposure=min(
                        (found.exposure for found in impact.servers),
                        key=exposure_rank,
                        default=None,
                    ),
                )
                for impact in impacts
            ],
            unsettled=None if unsettled is None else str(unsettled.reason),
        )

    @router.get("/servers/{name}/fixes")
    def list_fixes(name: str, admin: Actor) -> ServerFixes:
        """What to fix on the server by package, first things first. It is not connected to."""
        packages, unsettled = application.remediation.packages_of(name)
        return ServerFixes(
            packages=[_package(each) for each in packages],
            unsettled=None if unsettled is None else str(unsettled.reason),
        )

    @router.get("/servers/{name}/runbook")
    def read_runbook(name: str, advisory_id: str, admin: Actor) -> RunbookView:
        impact, book = application.remediation.fix(advisory_id, name)
        # The writer makes a step of each of the server's impacts, in their order.
        found = [each for each in impact.servers if each.server == book.server]
        past = runner.of_server(book.server)
        views: dict[int | None, list[RunbookCommandView]] = {}
        for position, command in enumerate(runbook_commands(book)):
            before = latest(command, book, past)
            view = RunbookCommandView(
                position=position,
                kind=command.kind,
                text=command.text,
                held=command.held,
                latest=None if before is None else summary(before),
            )
            views.setdefault(command.step, []).append(view)
        return RunbookView(
            advisory_id=book.advisory_id,
            server=book.server,
            malicious=book.malicious,
            steps=[
                RunbookStepView(
                    package=step.package,
                    installed_version=step.installed_version,
                    fixed_version=step.fixed_version,
                    notes=list(step.notes),
                    commands=views.get(number, []),
                    effect=_effect(step, each),
                )
                for number, (step, each) in enumerate(zip(book.steps, found, strict=True))
            ],
            restart=views.get(None, []),
            restart_notes=list(book.restart_notes),
            response=list(book.response),
            others=_others(impact, book.server),
            not_known=list(impact.not_known),
        )

    @router.post("/servers/{name}/runbook/explanation")
    async def explain(name: str, form: RunbookExplanationForm, admin: Actor) -> RunbookExplanation:
        """Have the model for automatic tasks explain a runbook (#209).

        It changes no command or verdict (AGT-03). It is asked only here, when an administrator
        wants it, and what it wrote is not kept.
        """
        book = await application.explain_runbook(form.advisory_id, name)
        note = book.explanation_note
        return RunbookExplanation(text=book.explanation, note=note, why=_WHY.get(note))

    @router.post("/servers/{name}/runbook/commands", status_code=201)
    def prepare(name: str, form: RunbookCommandForm, admin: Actor) -> WorkCommandSummary:
        """Put a runbook's command up for approval. It runs nothing, and one already up is kept."""
        book = runbook(name, form.advisory_id)
        commands = runbook_commands(book)
        chosen = commands[form.position] if 0 <= form.position < len(commands) else None
        if chosen is None or chosen.held is not None or chosen.text != form.text:
            raise RemediationError(
                "The runbook has no such command to run any more", code="runbook_changed"
            )
        before = latest(chosen, book, runner.of_server(book.server))
        going = (WorkCommandState.WAITING, WorkCommandState.RUNNING)
        if before is None or before.state not in going:
            reason = chosen.reason(book.advisory_id)
            before = application.work_commands.propose(book.server, chosen.text, reason)
        return summary(before)

    @router.get("/servers/{name}/commands")
    def list_commands(name: str, admin: Actor) -> list[WorkCommandSummary]:
        server = application.servers.get(name).name
        return [summary(command) for command in runner.of_server(server)]

    @router.get("/commands/{command_id}")
    def read_command(command_id: int, admin: Actor) -> WorkCommandSummary:
        return summary(runner.get(command_id))

    @router.post("/commands/{command_id}/run", status_code=202)
    async def run(command_id: int, admin: Actor) -> WorkCommandSummary:
        """Approve a command, which starts it once. The answer comes while it runs."""
        command = await runner.run(command_id, actor=admin)
        return await run_in_threadpool(summary, command)

    @router.post("/commands/{command_id}/deny")
    def deny(command_id: int, admin: Actor) -> WorkCommandSummary:
        application.work_commands.deny(command_id, actor=admin)
        return summary(runner.get(command_id))

    @router.get("/commands/{command_id}/output")
    async def output(command_id: int, admin: Actor) -> WorkOutputText:
        """What the command printed so far, for the administrator. The model is not told."""
        printed = runner.output(command_id)
        return WorkOutputText(text=visible_text(printed.text), cut=printed.cut, most_sent=MOST_SENT)

    @router.post("/commands/{command_id}/send", status_code=204)
    def send(command_id: int, form: WorkOutputForm, admin: Actor) -> None:
        """Let the model read this of the output, once the conversation goes on (SEC-04).

        It is what the administrator saw and left in: nothing is sent without this.
        """
        runner.send(command_id, form.text)

    return router


def _effect(step: RunbookStep, impact: ServerImpact) -> RunbookEffect:
    simulation = step.test.simulation
    untested = None
    if simulation.outcome is SimulationOutcome.UNKNOWN:
        if step.test.fixed_version is None:
            untested = "no_fix"
        elif simulation.reason == NOT_IN_CONVERSATION:
            untested = "not_run"
    return RunbookEffect(
        change=step.test.change,
        outcome=simulation.outcome,
        untested=untested,
        reason=simulation.reason,
        installed=list(simulation.installed),
        upgraded=list(simulation.upgraded),
        removed=list(simulation.removed),
        together=_together(step.test.together),
        restart=impact.restart,
        services=list(impact.services),
        reboot_pending=impact.reboot_pending,
        unknowns=list(impact.unknowns),
    )


def _together(simulation: Simulation | None) -> RunbookTogether | None:
    if simulation is None:
        return None
    return RunbookTogether(
        outcome=simulation.outcome,
        untested="not_run" if simulation.reason == NOT_IN_CONVERSATION else None,
        reason=simulation.reason,
        removed=list(simulation.removed),
        left_out=len(simulation.left_out),
    )


def _others(impact: Impact, server: str) -> list[AffectedServer]:
    """The other servers a vulnerability affects, by name."""
    others = []
    for name in sorted({each.server for each in impact.servers} - {server}):
        found = [each for each in impact.servers if each.server == name]
        others.append(
            AffectedServer(
                server=name,
                packages=sorted({f"{each.package} {each.version}" for each in found}),
                fixable=any(each.fix is FixStatus.AVAILABLE for each in found),
                suppressed=all(each.suppressed for each in found),
            )
        )
    return others


def _package(fix: PackageFix) -> PackageFixView:
    impact, first = fix.first
    return PackageFixView(
        ecosystem=first.ecosystem,
        package=first.package,
        version=first.version,
        location=first.location,
        kernel=fix.kernel,
        malicious=fix.malicious,
        severity=fix.severity,
        exposure=min((found.exposure for _, found in fix.found), key=exposure_rank),
        fixable=fix.fixable,
        fixed_version=first.fixed_version,
        restart=first.restart,
        runbook=impact.advisory_id,
        advisories=[each.advisory_id for each, _ in fix.found],
        records=sorted({found.advisory_id for _, found in fix.found}),
    )
