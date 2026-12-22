from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends
from starlette.concurrency import run_in_threadpool

from agent.application import Application
from agent.assistant import visible_text
from agent.remediation import (
    MOST_SENT,
    WorkCommand,
    WorkCommandState,
    has_long_gap,
    unusual_characters,
)
from agent.users import User
from agent.web.page_access import PageAccess
from agent.web.page_error import PageError
from agent.web.passphrase_form import PassphraseForm
from agent.web.work_account_form import WorkAccountForm
from agent.web.work_account_summary import WorkAccountSummary
from agent.web.work_command_summary import WorkCommandSummary
from agent.web.work_output_form import WorkOutputForm
from agent.web.work_output_text import WorkOutputText

NO_ADMIN = "There is no administrator yet. Make one with: vuln-agent user create-admin LOGIN"
# When a command that still runs is pointed out.
OVERDUE = timedelta(minutes=30)


def work_router(application: Application, access: PageAccess | None = None) -> APIRouter:
    """Work accounts, and deciding on the commands proposed for servers (REM-01).

    These are administrators' decisions, each recorded with who made it: no tool of the model
    reaches them, and resuming a conversation does not stand for them (SEC-06). No route takes a
    command from the browser: it names one that was proposed, whose text cannot change, and that
    text is what runs. Without `access` the page is in development, where the first administrator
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
        )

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
    def lock(name: str, admin: Actor) -> WorkAccountSummary:
        application.work_keys.lock(name, actor=admin)
        return account(name, admin)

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
