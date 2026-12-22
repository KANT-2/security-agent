from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Path, Response

from agent.application import Application
from agent.results import Severity, highest_severity, severity_rank
from agent.scan import Suppression, SuppressionTarget
from agent.storage import storable_text
from agent.users import User
from agent.web.lowering_form import LoweringForm
from agent.web.lowering_summary import LoweringSummary
from agent.web.open_result_summary import OpenResultSummary
from agent.web.page_access import PageAccess
from agent.web.page_error import PageError
from agent.web.revocations_form import RevocationsForm
from agent.web.suppression_form import SuppressionForm
from agent.web.suppression_summary import SuppressionSummary
from agent.web.suppressions_form import SuppressionsForm
from agent.web.suppressions_made import SuppressionsMade

NO_ADMIN = "There is no administrator yet. Make one with: vuln-agent user create-admin LOGIN"
NOT_AN_ADMIN = "Only an approved administrator can do this"
NOT_OPEN = "The result is not open on every server chosen, or is suppressed there already"
NO_REASON = "A suppression needs a reason"
NOT_LOWERABLE = (
    "The severity cannot be lowered so on every server chosen: it changed, or is lowered already"
)
NOT_IN_FORCE = "No such suppression is in force"


def suppression_router(application: Application, access: PageAccess | None = None) -> APIRouter:
    """Hiding a result from the alerts until a date, or lowering its severity, by administrators
    only (AGT-04).

    It goes straight into the store: never through a conversation, and no tool of the model
    reaches these routes (SEC-06). Verdicts and the record of results stay as they are. Only what
    scheduled scans found and is still there can be suppressed, so nobody hides beforehand what
    has not been seen. Without `access` the page is in development.
    """
    page = access or PageAccess(application, production=False)
    router = APIRouter(prefix="/api/suppressions", tags=["suppressions"])
    store = application.suppressions

    def actor(user: Annotated[User | None, Depends(page.admin)]) -> int:
        if user is None:
            raise PageError(403, NO_ADMIN, code="no_admin")
        return user.id

    Actor = Annotated[int, Depends(actor)]

    def fields(suppression: Suppression, logins: dict[int, str]) -> dict[str, Any]:
        return {
            "id": suppression.id,
            "kind": suppression.target_kind,
            "target": suppression.target,
            "servers": list(suppression.servers),
            "reason": suppression.reason,
            "created_by": logins[suppression.created_by],
            "created_at": suppression.created_at,
            "expires_at": suppression.expires_at,
        }

    def summary(suppression: Suppression, logins: dict[int, str]) -> SuppressionSummary:
        return SuppressionSummary(**fields(suppression, logins))

    def lowering(suppression: Suppression, logins: dict[int, str]) -> LoweringSummary:
        return LoweringSummary(
            **fields(suppression, logins),
            severity=suppression.severity,
            lowered_from=suppression.lowered_from,
        )

    def open_results() -> list[OpenResultSummary]:
        hidden = {
            (each.target_kind, each.target, server)
            for each in store.in_force()
            for server in each.servers
        }
        servers: dict[tuple[SuppressionTarget, str], set[str]] = defaultdict(set)
        packages: dict[str, set[str]] = defaultdict(set)
        malicious = set()
        # Up to which severity of the data each is lowered: one rated higher since is not (AGT-04).
        lowered = {
            (each.target, server): each.lowered_from
            for each in reversed(store.lowered())
            for server in each.servers
        }
        rated: dict[str, dict[str, Severity]] = defaultdict(dict)
        for found in application.reports.open_findings():
            finding = found.finding
            key = (SuppressionTarget.ADVISORY, finding.advisory_id)
            if (*key, finding.server) in hidden:
                continue
            servers[key].add(finding.server)
            packages[finding.advisory_id].add(finding.package)
            if finding.malicious:
                malicious.add(finding.advisory_id)
            elif finding.severity is not None:
                on = rated[finding.advisory_id]
                on[finding.server] = highest_severity([finding.severity, on.get(finding.server)])
        for result in application.reports.vulnerable_checks():
            key = (SuppressionTarget.CHECK, result.check)
            if (*key, result.server) not in hidden:
                servers[key].add(result.server)

        def lowerable(kind: SuppressionTarget, target: str) -> list[str]:
            if kind is not SuppressionTarget.ADVISORY or target in malicious:
                return []
            return sorted(
                server
                for server, severity in rated.get(target, {}).items()
                if severity is not Severity.LOW
                and ((seen := lowered.get((target, server))) is None or severity.level > seen.level)
            )

        def severity(kind: SuppressionTarget, target: str) -> Severity | None:
            if kind is not SuppressionTarget.ADVISORY or target in malicious:
                return None
            on = rated.get(target, {})
            return highest_severity(on[s] for s in lowerable(kind, target) or on)

        shown = [
            OpenResultSummary(
                kind=kind,
                target=target,
                malicious=kind is SuppressionTarget.ADVISORY and target in malicious,
                packages=sorted(packages[target]) if kind is SuppressionTarget.ADVISORY else [],
                servers=sorted(on),
                severity=severity(kind, target),
                lowerable=lowerable(kind, target),
            )
            for (kind, target), on in servers.items()
        ]
        # As an alert tells them: malicious packages, vulnerabilities by severity, checks.
        return sorted(
            shown, key=lambda r: (not r.malicious, r.kind, severity_rank(r.severity), r.target)
        )

    @router.get("")
    def list_suppressions() -> list[SuppressionSummary]:
        """The suppressions in force, newest first."""
        logins = {user.id: user.login for user in application.users.all()}
        return [summary(each, logins) for each in store.in_force()]

    @router.get("/open-results")
    def list_open_results() -> list[OpenResultSummary]:
        """What could be suppressed: malicious packages first, then vulnerabilities and checks."""
        return open_results()

    @router.post("", status_code=201)
    def suppress(form: SuppressionForm, admin: Actor) -> SuppressionSummary:
        reason = storable_text(form.reason).strip()
        if not reason:
            raise PageError(400, NO_REASON, code="suppression_reason")
        found = next(
            (r for r in open_results() if (r.kind, r.target) == (form.kind, form.target)), None
        )
        if found is None or not set(form.servers) <= set(found.servers):
            raise PageError(409, NOT_OPEN, code="suppression_not_open")
        expires_at = datetime.now(UTC) + timedelta(days=form.days)
        try:
            made = store.suppress(
                form.kind, found.target, reason, expires_at, form.servers, actor=admin
            )
        except PermissionError:
            raise PageError(403, NOT_AN_ADMIN, code="admin_only") from None
        return summary(made, {admin: application.users.get(admin).login})

    @router.post("/together", status_code=201)
    def suppress_together(form: SuppressionsForm, admin: Actor) -> SuppressionsMade:
        """Hide several results of one server by one decision, such as a package's."""
        reason = storable_text(form.reason).strip()
        if not reason:
            raise PageError(400, NO_REASON, code="suppression_reason")
        server = application.servers.get(form.server).name
        if form.kind is SuppressionTarget.ADVISORY:
            found = {f.finding.advisory_id for f in application.reports.open_findings(server)}
        else:
            checks = application.reports.vulnerable_checks()
            found = {result.check for result in checks if result.server == server}
        found -= {s.target for s in store.active_for(server) if s.target_kind is form.kind}
        if not set(form.targets) <= found:
            raise PageError(409, NOT_OPEN, code="suppression_not_open")
        expires_at = datetime.now(UTC) + timedelta(days=form.days)
        targets = [(form.kind, target) for target in form.targets]
        try:
            count = store.suppress_together(targets, reason, expires_at, server, actor=admin)
        except PermissionError:
            raise PageError(403, NOT_AN_ADMIN, code="admin_only") from None
        return SuppressionsMade(count=count, expires_at=expires_at)

    @router.post("/revoke", status_code=204)
    def revoke_together(form: RevocationsForm, admin: Actor) -> Response:
        """End several now, such as those one decision made. One that has ended already stays so."""
        try:
            store.revoke_together(form.ids, actor=admin)
        except PermissionError:
            raise PageError(403, NOT_AN_ADMIN, code="admin_only") from None
        return Response(status_code=204)

    @router.get("/lowered")
    def list_lowered() -> list[LoweringSummary]:
        """The severities lowered now, newest first."""
        logins = {user.id: user.login for user in application.users.all()}
        return [lowering(each, logins) for each in store.lowered()]

    @router.post("/lowered", status_code=201)
    def lower(form: LoweringForm, admin: Actor) -> LoweringSummary:
        reason = storable_text(form.reason).strip()
        if not reason:
            raise PageError(400, NO_REASON, code="suppression_reason")
        found = next(
            (
                r
                for r in open_results()
                if (r.kind, r.target) == (SuppressionTarget.ADVISORY, form.target)
            ),
            None,
        )
        if (
            found is None
            or found.severity is not form.lowered_from
            or form.severity.level >= form.lowered_from.level
            or not set(form.servers) <= set(found.lowerable)
        ):
            raise PageError(409, NOT_LOWERABLE, code="severity_not_lowerable")
        try:
            made = store.lower(
                form.target,
                form.severity,
                form.lowered_from,
                reason,
                datetime.now(UTC) + timedelta(days=form.days),
                form.servers,
                actor=admin,
            )
        except PermissionError:
            raise PageError(403, NOT_AN_ADMIN, code="admin_only") from None
        return lowering(made, {admin: application.users.get(admin).login})

    @router.post("/{suppression_id}/revoke", status_code=204)
    def revoke(suppression_id: Annotated[int, Path(ge=1, le=2**63 - 1)], admin: Actor) -> Response:
        """End it now. What it hid is told once more by the next scan if it is still there."""
        try:
            store.revoke(suppression_id, actor=admin)
        except PermissionError:
            raise PageError(403, NOT_AN_ADMIN, code="admin_only") from None
        except LookupError:
            raise PageError(404, NOT_IN_FORCE, code="suppression_ended") from None
        return Response(status_code=204)

    return router
