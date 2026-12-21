import asyncio
import logging
from collections.abc import Iterable, Sequence
from dataclasses import replace

from agent.advisories import Advisory
from agent.assistant.check_draft import CURRENT_DRAFT, CheckDraft
from agent.assistant.check_writing_answer import CheckWritingAnswer
from agent.assistant.check_writing_attempt import CheckWritingAttempt
from agent.assistant.check_writing_instructions import CHECK_WRITING_INSTRUCTIONS
from agent.assistant.check_writing_outcome import CheckWritingOutcome
from agent.assistant.check_writing_request import CheckWritingRequest
from agent.assistant.check_writing_result import CheckWritingResult
from agent.assistant.check_writing_store import CheckWritingStore
from agent.assistant.classification_round import ERRORS_BEFORE_STOP, FAILURES_BEFORE_PERSON
from agent.assistant.round_stop import RoundStop
from agent.assistant.task_agent import TaskAgent
from agent.assistant.task_error_cause import TaskErrorCause
from agent.assistant.task_result import TaskResult
from agent.assistant.task_result_kind import TaskResultKind
from agent.assistant.task_spec import TASK_TOOLS, TaskSpec
from agent.checks import CheckError, CheckStore
from agent.models import ModelTask
from agent.probes import FactCatalog
from agent.scan import Scanner
from agent.servers import ServerError

logger = logging.getLogger(__name__)

WRITE_CHECK_TASK = TaskSpec(
    ModelTask.WRITE_CHECK,
    CHECK_WRITING_INSTRUCTIONS,
    CheckWritingAnswer,
    tuple(sorted(TASK_TOOLS)),
)

# Runs that asked nothing: they leave the rest for the next round.
_UNASKED = {TaskResultKind.NO_MODEL: RoundStop.NO_MODEL, TaskResultKind.STOPPED: RoundStop.STOPPED}


class CheckWriter:
    """Has the model write a check for each vulnerability that needs one (AGT-05 step 4).

    `agent` has the tools of `writing_tools`, which save drafts only. A vulnerability with a check
    is never asked about again, whoever wrote it and even if an administrator dismissed it
    (`_has_check`). Of the others, one no fact could tell is not asked again, one that lacked a
    fact is once a fact it proposed is in the catalog, and one that failed is until it has failed
    `FAILURES_BEFORE_PERSON` times in a row, as in the classification (#90). For these it all
    starts over when an administrator has the vulnerability classified again.

    At most `max_asked` are asked in a round. Without a model nothing is.
    """

    def __init__(
        self,
        agent: TaskAgent,
        facts: FactCatalog,
        checks: CheckStore,
        history: CheckWritingStore,
        scanner: Scanner,
        *,
        max_asked: int,
    ) -> None:
        if max_asked < 1:
            raise ValueError("The limit must be at least 1")
        self.agent = agent
        self.facts = facts
        self.checks = checks
        self.history = history
        self.scanner = scanner
        self.max_asked = max_asked

    async def write(self, advisories: Sequence[Advisory]) -> CheckWritingResult:
        """Write about each in order, but those whose latest runs were errors last."""
        accepted = {spec.name for spec in self.facts.all()}
        earlier: list[CheckWritingAttempt] = []
        to_ask: list[tuple[CheckWritingRequest, Sequence[CheckWritingAttempt]]] = []
        for request in map(CheckWritingRequest.about, advisories):
            if self._has_check(request):
                continue
            attempts = self.history.attempts(request.advisory_id, request.fingerprint)
            if attempts and _settled(attempts, accepted):
                earlier.append(attempts[-1])
            else:
                to_ask.append((request, attempts))
        if to_ask and not self.agent.has_model:
            # Also when it cannot be created, such as without its key: a setting is not the
            # vulnerability's fault, so nothing is kept against it.
            return CheckWritingResult(
                earlier=tuple(earlier),
                not_asked=tuple(request.advisory_id for request, _ in to_ask),
                stopped=RoundStop.NO_MODEL,
            )
        to_ask.sort(key=lambda asked: _errors_in_a_row(asked[1]))

        done: list[CheckWritingAttempt] = []
        needs_person: set[str] = set()
        errors = 0
        stopped: RoundStop | None = None
        left = to_ask
        while left and stopped is None:
            if len(done) >= self.max_asked:
                stopped = RoundStop.LIMIT
                break
            request, attempts = left[0]
            if self._has_check(request):
                # Another record of the same vulnerability got its check in this round.
                left = left[1:]
                continue
            draft = CheckDraft(request)
            token = CURRENT_DRAFT.set(draft)
            try:
                result = await self.agent.run(WRITE_CHECK_TASK, request.data)
            finally:
                CURRENT_DRAFT.reset(token)
            if (stopped := _UNASKED.get(result.kind)) is not None:
                break
            left = left[1:]
            attempt = _attempt(draft, result)
            self.history.add(attempt)
            done.append(attempt)
            if _failures_in_a_row([*attempts, attempt]) >= FAILURES_BEFORE_PERSON:
                needs_person.add(request.advisory_id)
            errors = errors + 1 if attempt.outcome is CheckWritingOutcome.ERROR else 0
            if errors >= ERRORS_BEFORE_STOP and left:
                stopped = RoundStop.ERRORS_IN_A_ROW
        return CheckWritingResult(
            tuple(done),
            frozenset(needs_person),
            tuple(earlier),
            tuple(request.advisory_id for request, _ in left),
            stopped,
        )

    def _has_check(self, request: CheckWritingRequest) -> bool:
        """Whether a check was written for the record, or there are checks about all it covers.

        A record can cover several CVEs, as Red Hat's do: a check about one of them does not tell
        about the others.
        """
        if self.history.was_written(request.advisory_id):
            return True
        named = self.checks.named(request.ids)
        cves = {each for each in request.ids if each.startswith("CVE-")}
        return request.advisory_id in named or (cves <= named if cves else bool(named))

    async def try_out(self, name: str, version: int, servers: Iterable[str]) -> None:
        """Run a draft once on the latest snapshots of the servers, for administrators to see
        (AGT-05 step 5).

        It is kept as run by code, so an administrator still has to try the draft before
        activating it (SRV-04, 2026-12-21). Neither the message nor a model gets the verdict
        (AGT-04). One that could not run is not kept, as for an administrator's.
        """
        check = self.checks.get(name, version)
        for server in servers:
            try:
                # It runs a program (CHK-03), so not in the thread that answers the web page.
                trial = await asyncio.to_thread(self.scanner.try_check, check, server)
            except (CheckError, ServerError) as error:
                # Such as a server unregistered since. The administrator tries it in any case.
                logger.warning("Could not try a draft (%s)", type(error).__name__)
                continue
            if trial.ran:
                self.checks.save_trial(replace(trial, by_code=True))


def _attempt(draft: CheckDraft, result: TaskResult) -> CheckWritingAttempt:
    """What the run came to. A saved draft counts whatever the model said or did after it."""
    answer = result.answer if isinstance(result.answer, CheckWritingAnswer) else None
    about = (draft.request.advisory_id, draft.request.fingerprint)
    reason = answer.reason if answer else ""
    if draft.saved is not None:
        check = (draft.saved.name, draft.saved.version)
        return CheckWritingAttempt(*about, CheckWritingOutcome.WRITTEN, check, reason=reason)
    if result.kind is TaskResultKind.REFUSAL:
        return CheckWritingAttempt(*about, CheckWritingOutcome.REFUSAL)
    if result.kind is TaskResultKind.ERROR:
        return CheckWritingAttempt(
            *about,
            CheckWritingOutcome.ERROR,
            error_type=result.detail or "Error",
            caused_by_request=result.cause is TaskErrorCause.REQUEST,
        )
    if answer is not None and answer.outcome == "facts_missing":
        needs = tuple(dict.fromkeys(draft.needs))
        return CheckWritingAttempt(
            *about, CheckWritingOutcome.FACTS_MISSING, needs=needs, reason=reason
        )
    if answer is not None and answer.outcome == "cannot_tell":
        return CheckWritingAttempt(*about, CheckWritingOutcome.CANNOT_TELL, reason=reason)
    # No answer, or it says a check was written and none was saved.
    return CheckWritingAttempt(*about, CheckWritingOutcome.INVALID, reason=reason)


def _settled(attempts: Sequence[CheckWritingAttempt], accepted: set[str]) -> bool:
    """Whether asking again would give the same answer, or a person has to look first."""
    latest = attempts[-1]
    match latest.outcome:
        case CheckWritingOutcome.CANNOT_TELL:
            return True
        case CheckWritingOutcome.FACTS_MISSING:
            return accepted.isdisjoint(latest.needs)
    return _failures_in_a_row(attempts) >= FAILURES_BEFORE_PERSON


def _failures_in_a_row(attempts: Sequence[CheckWritingAttempt]) -> int:
    """Failures since the last answer. An error that is not the request's fault neither counts
    nor starts the count again."""
    failures = 0
    for attempt in reversed(attempts):
        if attempt.is_failure:
            failures += 1
        elif attempt.outcome is not CheckWritingOutcome.ERROR:
            break
    return failures


def _errors_in_a_row(attempts: Sequence[CheckWritingAttempt]) -> int:
    errors = 0
    for attempt in reversed(attempts):
        if attempt.outcome is not CheckWritingOutcome.ERROR:
            break
        errors += 1
    return errors
