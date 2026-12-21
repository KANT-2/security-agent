from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Path, Response

from agent.application import Application
from agent.scan import Suppression, SuppressionTarget
from agent.storage import storable_text
from agent.users import User
from agent.web.open_result_summary import OpenResultSummary
from agent.web.page_access import PageAccess
from agent.web.page_error import PageError
from agent.web.suppression_form import SuppressionForm
from agent.web.suppression_summary import SuppressionSummary

NO_ADMIN = "There is no administrator yet. Make one with: vuln-agent user create-admin LOGIN"
NOT_AN_ADMIN = "Only an approved administrator can do this"
NOT_OPEN = "The result is not open on every server chosen, or is suppressed there already"
NO_REASON = "A suppression needs a reason"
NOT_IN_FORCE = "No such suppression is in force"


def suppression_router(application: Application, access: PageAccess | None = None) -> APIRouter:
    """Hiding a result from the alerts until a date, by administrators only (AGT-04).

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

    def summary(suppression: Suppression, logins: dict[int, str]) -> SuppressionSummary:
        return SuppressionSummary(
            id=suppression.id,
            kind=suppression.target_kind,
            target=suppression.target,
            servers=list(suppression.servers),
            reason=suppression.reason,
            created_by=logins[suppression.created_by],
            created_at=suppression.created_at,
            expires_at=suppression.expires_at,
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
        for found in application.reports.open_findings():
            finding = found.finding
            key = (SuppressionTarget.ADVISORY, finding.advisory_id)
            if (*key, finding.server) in hidden:
                continue
            servers[key].add(finding.server)
            packages[finding.advisory_id].add(finding.package)
            if finding.malicious:
                malicious.add(finding.advisory_id)
        for result in application.reports.vulnerable_checks():
            key = (SuppressionTarget.CHECK, result.check)
            if (*key, result.server) not in hidden:
                servers[key].add(result.server)
        shown = [
            OpenResultSummary(
                kind=kind,
                target=target,
                malicious=kind is SuppressionTarget.ADVISORY and target in malicious,
                packages=sorted(packages[target]) if kind is SuppressionTarget.ADVISORY else [],
                servers=sorted(on),
            )
            for (kind, target), on in servers.items()
        ]
        # As an alert tells them: malicious packages, vulnerabilities, checks.
        return sorted(shown, key=lambda r: (not r.malicious, r.kind, r.target))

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
