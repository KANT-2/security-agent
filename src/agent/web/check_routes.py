from collections import defaultdict
from typing import Annotated

from fastapi import APIRouter, Depends

from agent.application import Application
from agent.checks import Check, CheckTrial, UnusualCharacter
from agent.scan import SuppressionTarget
from agent.users import User
from agent.web.activation_scope import ActivationScope
from agent.web.check_detail import CheckDetail
from agent.web.check_summary import CheckSummary
from agent.web.check_trials import CheckTrials
from agent.web.draft_summary import DraftSummary
from agent.web.example_summary import ExampleSummary
from agent.web.in_use_summary import InUseSummary
from agent.web.page_access import PageAccess
from agent.web.replaced_version import ReplacedVersion
from agent.web.server_choice import ServerChoice


def check_router(application: Application, access: PageAccess | None = None) -> APIRouter:
    """Checks and their activation (SRV-04).

    Every user may read checks, as a conversation shows the ones the model wrote. Trying one on a
    server, activating, dismissing and deactivating are the administrator's: administrators only,
    recorded with who did it (WEB-01), and so is the list of drafts, which tells their verdicts.
    Verdicts of a trial go to them alone, never into a conversation (AGT-04). No tool of the model
    reaches them, and resuming a conversation does not stand for them. Without `access` the page
    is in development.
    """
    router = APIRouter(prefix="/api/checks", tags=["checks"])
    checks = application.checks
    page = access or PageAccess(application, production=False)

    def actor(user: Annotated[User | None, Depends(page.admin)]) -> int | None:
        return user.id if user else None

    Actor = Annotated[int | None, Depends(actor)]

    def summary(check: Check) -> CheckSummary:
        activation = str(checks.activation(check.name, check.version))
        return CheckSummary(
            name=check.name, version=check.version, author=check.author, activation=activation
        )

    @router.get("")
    def list_checks() -> list[CheckSummary]:
        return [summary(check) for check in checks.all()]

    @router.get("/all-servers")
    def checks_of_all_servers() -> list[CheckSummary]:
        """The versions applied to all servers, to offer for a server registered later (SRV-04).

        None reaches a new server on its own: the page asks the administrator, who applies each
        one there with `activate`.
        """
        return [summary(check) for check in checks.activated_on_all_servers()]

    @router.get("/drafts", dependencies=[Depends(page.admin)])
    def list_drafts() -> list[DraftSummary]:
        """The drafts that wait for an administrator's decision, newest first (SRV-04, AGT-05)."""
        return [
            DraftSummary(
                name=draft.check.name,
                version=draft.check.version,
                advisories=list(draft.check.advisories),
                written_at=draft.written_at,
                written_by=draft.written_by,
                needed=draft.needs_trial,
                verdicts=dict(draft.verdicts),
            )
            for draft in checks.drafts()
        ]

    @router.get("/in-use", dependencies=[Depends(page.admin)])
    def list_in_use() -> list[InUseSummary]:
        """The checks in use and on which servers, to turn off or to apply to more (SRV-04)."""
        hidden = {
            (each.target, server)
            for each in application.suppressions.in_force()
            if each.target_kind is SuppressionTarget.CHECK
            for server in each.servers
        }
        found: dict[tuple[str, int], list[str]] = defaultdict(list)
        for result in application.reports.vulnerable_checks():
            if (result.check, result.server) not in hidden:
                found[result.check, result.version].append(result.server)
        return [
            InUseSummary(
                name=each.check.name,
                version=each.check.version,
                author=each.check.author,
                advisories=list(each.check.advisories),
                servers=list(each.servers),
                found_on=found[each.check.name, each.check.version],
                replaced=dict(each.replaced),
            )
            for each in checks.in_use()
        ]

    @router.get("/{name}/{version}")
    def show_check(name: str, version: int) -> CheckDetail:
        """The source, the version in use to compare it with, and the examples (SRV-04)."""
        check = checks.get(name, version)
        in_use = checks.in_use_before(name, version)
        replaces = in_use and ReplacedVersion(
            version=in_use.version,
            source=in_use.source,
            advisories=list(in_use.advisories),
            servers=list(checks.activation(name, in_use.version).servers),
        )
        octal = {spec.name for spec in application.facts.all() if spec.octal}
        examples = [
            ExampleSummary(
                expected=example.expected,
                facts=dict(example.snapshot.facts),
                octal=sorted(octal & set(example.snapshot.facts)),
                packages=[
                    f"{p.ecosystem}/{p.name} {p.version}"
                    for p in example.snapshot.inventory.packages
                ],
            )
            for example in checks.examples(name, version)
        ]
        return CheckDetail(
            **summary(check).model_dump(),
            source=check.source,
            advisories=list(check.advisories),
            replaces=replaces,
            unusual_characters=UnusualCharacter.find_in(check.source),
            examples=examples,
        )

    @router.get("/{name}/{version}/trials", dependencies=[Depends(page.admin)])
    def show_trials(name: str, version: int) -> CheckTrials:
        return CheckTrials(
            needed=checks.needs_trial(name, version), trials=checks.trials(name, version)
        )

    @router.post("/{name}/{version}/try")
    def try_check(name: str, version: int, choice: ServerChoice, admin: Actor) -> CheckTrial:
        """Run it on the latest snapshot of a server, without connecting (SRV-04).

        `tried_at` is null if it could not run: that does not count as having seen it.
        """
        return application.try_check(name, version, choice.server, actor=admin)

    @router.post("/{name}/{version}/activate")
    def activate_check(
        name: str, version: int, scope: ActivationScope, admin: Actor
    ) -> CheckSummary:
        # Only a registered server can be named (SEC-02).
        server = application.servers.get(scope.server).name if scope.server else None
        checks.activate(name, version, server, actor=admin)
        return summary(checks.get(name, version))

    @router.post("/{name}/{version}/dismiss")
    def dismiss_check(name: str, version: int, admin: Actor) -> CheckSummary:
        checks.dismiss(name, version, actor=admin)
        return summary(checks.get(name, version))

    @router.post("/{name}/{version}/deactivate")
    def deactivate_check(
        name: str, version: int, scope: ActivationScope, admin: Actor
    ) -> CheckSummary:
        server = application.servers.get(scope.server).name if scope.server else None
        checks.deactivate(name, version, server, actor=admin)
        return summary(checks.get(name, version))

    return router
