from collections.abc import Sequence
from typing import Annotated

from fastapi import APIRouter, Depends, Response

from agent.application import Application
from agent.assistant import (
    FAILURES_BEFORE_PERSON,
    AttemptKind,
    ClassificationDecision,
    ClassificationRequest,
    failures_in_a_row,
    is_malicious,
    latest_failure,
)
from agent.scan import AffectedPackage, RecordedAdvisoryEvent, pick_record
from agent.storage import storable_text
from agent.users import User
from agent.web.attempt_summary import AttemptSummary
from agent.web.classification_detail import ClassificationDetail
from agent.web.classification_status import ClassificationStatus
from agent.web.classification_summary import ClassificationSummary
from agent.web.decision_form import DecisionForm
from agent.web.decision_summary import DecisionSummary
from agent.web.page_access import PageAccess
from agent.web.page_error import PageError

NO_ADMIN = "There is no administrator yet. Make one with: vuln-agent user create-admin LOGIN"
NOT_AN_ADMIN = "Only an approved administrator can do this"
NOT_SEEN = "No kept event holds this vulnerability, and no administrator set its answer"
NOT_IN_AN_EVENT = "No kept event holds this vulnerability"
MALICIOUS = "Code answers malicious package records: they take no decision"


def classification_router(application: Application, access: PageAccess | None = None) -> APIRouter:
    """How new vulnerabilities were classified, and the administrators' answers (AGT-05, #65).

    Administrators set an answer or have a vulnerability asked again here, straight into the
    store: never through a conversation, and no tool of the model reaches these routes (SRV-04,
    AGT-04). In production the signed-in administrator decides; in development the first
    administrator the page stands for, as with checks and reading as root (WEB-01). Only
    vulnerabilities an event recorded can be decided, as only registered servers can be named
    (SEC-02), and MAL- records never: code answers them (12/18 decision 16). Nothing here calls
    a model. Without `access` the page is in development.
    """
    page = access or PageAccess(application, production=False)
    router = APIRouter(prefix="/api/classifications", tags=["classifications"])
    events = application.advisory_events
    store = application.classifications

    def actor(user: Annotated[User | None, Depends(page.admin)]) -> int:
        if user is None:
            raise PageError(403, NO_ADMIN, code="no_admin")
        return user.id

    Actor = Annotated[int, Depends(actor)]

    def request_of(advisory_id: str, places: Sequence[AffectedPackage]):
        """The question the classifier would ask now, from the record the event took."""
        record = pick_record(application.advisories, advisory_id, places, nvd=application.nvd)
        if record is None:
            return None
        return ClassificationRequest.about(application.advisories.described(record))

    def summary(
        advisory_id: str,
        event: RecordedAdvisoryEvent | None,
        decision: ClassificationDecision | None,
    ) -> tuple[ClassificationSummary, str | None]:
        """Where the vulnerability stands, and the fingerprint of its question now, if known."""
        category = event.category(advisory_id) if event else None
        places = event.affected_by(advisory_id) if event else ()
        servers = sorted({place.server for place in places})
        base = {"advisory_id": advisory_id, "category": category, "servers": servers}
        if category == "malicious" or is_malicious(advisory_id):
            return ClassificationSummary(**base, status=ClassificationStatus.BY_CODE), None
        request = request_of(advisory_id, places)
        fingerprint = request.fingerprint if request else None
        if decision is not None:
            # As the classifier tells it in the result message (12/18 decision 19).
            kept = decision.data_fingerprint
            changed = kept is not None and request is not None and kept != request.data_fingerprint
            shown = ClassificationSummary(
                **base,
                status=ClassificationStatus.DECIDED,
                triage=decision.triage,
                decided_by=decision.actor,
                data_changed=changed,
            )
            return shown, fingerprint
        if request is None:
            # The record is no longer in the vulnerability data: it is not asked.
            return ClassificationSummary(**base, status=ClassificationStatus.NOT_ASKED), None
        attempts = store.attempts(request.advisory_id, request.fingerprint)
        answers = [attempt for attempt in attempts if attempt.kind is AttemptKind.ANSWER]
        if answers and answers[-1].answer is not None:
            shown = ClassificationSummary(
                **base, status=ClassificationStatus.ANSWERED, triage=answers[-1].answer.triage
            )
            return shown, fingerprint
        failures = failures_in_a_row(attempts)
        if failures >= FAILURES_BEFORE_PERSON:
            last = latest_failure(attempts)
            status = ClassificationStatus.NEEDS_PERSON
        elif attempts:
            last = attempts[-1]
            status = ClassificationStatus.UNCLASSIFIED
        else:
            return ClassificationSummary(**base, status=ClassificationStatus.NOT_ASKED), fingerprint
        shown = ClassificationSummary(
            **base,
            status=status,
            failure=last.kind,
            error_type=last.error_type,
            failures_in_a_row=failures,
        )
        return shown, fingerprint

    def seen(advisory_id: str) -> tuple[str, RecordedAdvisoryEvent | None]:
        cleaned = storable_text(advisory_id)
        return cleaned, events.latest_with(cleaned)

    @router.get("")
    def list_classifications() -> list[ClassificationSummary]:
        """The vulnerabilities of the latest event, new, KEV and MAL- in that order, then those
        only an administrator's answer stands for, by ID (classification-admin-api.md item 3)."""
        decided = {decision.advisory_id: decision for decision in store.decided()}
        latest = events.recent(1)
        shown: list[ClassificationSummary] = []
        listed: set[str] = set()
        if latest:
            [event] = latest
            for advisory_id in (*event.new, *event.kev, *event.malicious):
                shown.append(summary(advisory_id, event, decided.get(advisory_id))[0])
                listed.add(advisory_id)
        for advisory_id in sorted(set(decided) - listed):
            event = events.latest_with(advisory_id)
            shown.append(summary(advisory_id, event, decided[advisory_id])[0])
        return shown

    @router.get("/{advisory_id}")
    def show_classification(advisory_id: str) -> ClassificationDetail:
        """Where one vulnerability stands, its answer, and its attempts since it was last asked
        again. The model's text in them is for administrators to read, never a tool's."""
        cleaned, event = seen(advisory_id)
        decision = store.decision(cleaned)
        if event is None and decision is None:
            raise PageError(404, NOT_SEEN, code="classification_missing")
        shown, fingerprint = summary(cleaned, event, decision)
        attempts = [
            AttemptSummary(
                at=at,
                fingerprint=attempt.fingerprint,
                current=attempt.fingerprint == fingerprint,
                kind=attempt.kind,
                triage=attempt.answer.triage if attempt.answer else None,
                reason=attempt.answer.reason if attempt.answer else None,
                returned_text=attempt.returned_text,
                refusal_reason=attempt.refusal_reason,
                error_type=attempt.error_type,
                caused_by_request=attempt.caused_by_request,
            )
            for at, attempt in store.since_asked_again(cleaned)
        ]
        decided = (
            DecisionSummary(triage=decision.triage, decided_by=decision.actor, at=decision.at)
            if decision is not None
            else None
        )
        return ClassificationDetail(**shown.model_dump(), decision=decided, attempts=attempts)

    @router.post("/{advisory_id}/decision")
    def decide(advisory_id: str, form: DecisionForm, admin: Actor) -> DecisionSummary:
        """Set the answer, as an approved administrator. The model never asks about it again
        until it is asked again (#65). The record's data is kept by its fingerprint, so the
        result message tells when it changes (2026-12-20)."""
        cleaned, event = seen(advisory_id)
        if event is None:
            raise PageError(404, NOT_IN_AN_EVENT, code="classification_no_event")
        if event.category(cleaned) == "malicious" or is_malicious(cleaned):
            raise PageError(400, MALICIOUS, code="classification_by_code")
        request = request_of(cleaned, event.affected_by(cleaned))
        try:
            decision = store.decide(
                cleaned,
                form.triage,
                actor=admin,
                note=form.note,
                data_fingerprint=request.data_fingerprint if request else None,
            )
        except PermissionError:
            raise PageError(403, NOT_AN_ADMIN, code="admin_only") from None
        return DecisionSummary(triage=decision.triage, decided_by=decision.actor, at=decision.at)

    @router.post("/{advisory_id}/ask-again", status_code=204)
    def ask_again(advisory_id: str, admin: Actor) -> Response:
        """Have the vulnerability asked again in the next run, withdrawing the answer an
        administrator set (12/18 decisions 14 and 15)."""
        cleaned, event = seen(advisory_id)
        if event is None and store.decision(cleaned) is None:
            raise PageError(404, NOT_SEEN, code="classification_missing")
        if (event is not None and event.category(cleaned) == "malicious") or is_malicious(cleaned):
            raise PageError(400, MALICIOUS, code="classification_by_code")
        try:
            store.ask_again(cleaned, admin)
        except PermissionError:
            raise PageError(403, NOT_AN_ADMIN, code="admin_only") from None
        return Response(status_code=204)

    return router
