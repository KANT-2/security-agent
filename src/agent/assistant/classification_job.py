import logging
from collections.abc import Callable, Sequence
from datetime import UTC, date, datetime

from agent.advisories import (
    Advisory,
    AdvisoryError,
    AdvisoryStore,
    KevClient,
    KevStore,
    NvdStore,
)
from agent.assistant.check_writer import CheckWriter
from agent.assistant.check_writing_message import check_writing_message
from agent.assistant.check_writing_outcome import CheckWritingOutcome
from agent.assistant.check_writing_result import CheckWritingResult
from agent.assistant.classification_message import classification_message
from agent.assistant.classification_run import ClassificationRun
from agent.assistant.classified_event import ClassifiedEvent
from agent.assistant.classifier import Classifier
from agent.assistant.main_conversations import MainConversations
from agent.assistant.posted_result import PostedResult
from agent.notify import Delivery, Notification, NotificationError, NotificationLog, send_all
from agent.results import ServerReport, UnknownReason
from agent.scan import AdvisoryEvent, AdvisoryEventKind, AdvisoryEventStore, Scanner
from agent.servers import ServerStore

logger = logging.getLogger(__name__)

TITLE = "New vulnerabilities classified"
FAILED = "Classifying new vulnerabilities failed"
NO_KEV = (
    "The KEV list could not be downloaded and none was kept before: only new vulnerabilities"
    " were chosen."
)
OUTDATED = "The vulnerability data could not be updated: the data kept before was used."


class ClassificationJob:
    """Classifies the new vulnerabilities on the registered servers, has the model write the
    checks some of them need, and tells the result (AGT-05). ClassificationTimer runs it every
    day in the web process (2026-12-21), and an administrator with `vuln-agent classify`.

    1. It updates the vulnerability data, with CISA's KEV list, and judges the latest snapshots
       again without connecting (Scanner.reevaluate, CHK-06).
    2. Code chooses the vulnerabilities to ask about and records the event (#63): those found
       that were published after `since`, and those in KEV, MAL- records too (12/16, #49).
       Findings NVD gave are read from `nvd`, by NVD's publication date and CVE id (#108).
    3. The classifier asks the model about each, as many as its round may (#66).
    4. The writer has the model write a check for those that need one, as drafts, at most as many
       as its limit. None of them judges anything until an administrator activates it (SRV-04).
    5. Code runs each draft once on the servers its vulnerability was found on. Only
       administrators see those verdicts (AGT-04).
    6. The message code wrote goes to the main conversation of every user who receives results,
       and to the notification channels given (WEB-02, OPS-02).

    The message holds no text a model wrote, so it is the same for every user and nothing is
    written for each one: the model is called once for each vulnerability asked, however many
    users receive the result. It runs apart from the scheduled scan, which never calls a model
    (OPS-01). When writing fails, the message says so and still tells the classification.
    """

    def __init__(
        self,
        servers: ServerStore,
        scanner: Scanner,
        advisories: AdvisoryStore,
        kev: KevClient,
        kev_store: KevStore,
        events: AdvisoryEventStore,
        classifier: Classifier,
        mains: MainConversations,
        recipients: Callable[[], Sequence[int]],
        notifications: NotificationLog | None = None,
        writer: CheckWriter | None = None,
        nvd: NvdStore | None = None,
    ) -> None:
        self.servers = servers
        self.scanner = scanner
        self.advisories = advisories
        self.kev = kev
        self.kev_store = kev_store
        self.events = events
        self.classifier = classifier
        self.mains = mains
        self.recipients = recipients
        self.notifications = notifications
        self.writer = writer
        self.nvd = nvd

    def can_tell(self, channels: Sequence[str]) -> bool:
        """Whether anyone would hear of the result, as for the scheduled scan (OPS-01)."""
        return bool(channels) or bool(self.recipients())

    async def run(
        self, since: date, channels: Sequence[str] = (), *, only_new: bool = False
    ) -> ClassificationRun:
        """Classify what is new since the date, tell it, and give back what was done.

        With `only_new`, for a run nobody waits for, the message leaves out what earlier runs
        told, and nothing is told when this one had nothing to ask (2026-12-21).

        A record is new if OSV says it was published after `since`, by its date in UTC
        (2026-12-20); one without a publication date never is. Raises NotificationError if a
        channel could not be told, after the main conversations were posted to and every
        channel was tried.
        """
        names = [server.name for server in self.servers.all()]
        reports = await self.scanner.reevaluate(names)
        kev, notes = await self._kev()
        if any(_outdated(report) for report in reports):
            notes.insert(0, OUTDATED)

        def is_new(advisory: Advisory) -> bool:
            published = advisory.published
            return published is not None and published.astimezone(UTC).date() > since

        def in_kev(advisory: Advisory) -> bool:
            return advisory.id in kev or any(alias in kev for alias in advisory.aliases)

        event = AdvisoryEvent.from_reports(
            AdvisoryEventKind.ADVISORIES_CHANGED,
            reports,
            self.advisories,
            is_new=is_new,
            in_kev=in_kev,
            nvd=self.nvd,
        )
        self.events.add(event)
        classified = await self.classifier.classify(event)
        writing, failure = await self._write(classified)
        if failure:
            notes.append(failure)
        parts = [
            classification_message(classified, only_new=only_new),
            check_writing_message(writing, only_new=only_new) if writing else "",
            *notes,
        ]
        message = "\n\n".join(part for part in parts if part)
        if only_new and not notes and _nothing_asked(classified, writing):
            return ClassificationRun(classified, message, writing=writing)
        users = list(self.recipients())
        result = PostedResult(classification=message)
        for user in users:
            self.mains.post(user, result)
        told = list(dict.fromkeys(channels))
        if told:
            self._record(await self._send(told, Notification(TITLE, message)))
        return ClassificationRun(classified, message, len(users), tuple(told), writing)

    async def tell_failure(self, cause: str, channels: Sequence[str] = ()) -> None:
        """Tell that a run nobody waits for failed. `cause` is the error's type, never its message,
        which may hold an address or a secret (OPS-01)."""
        message = f"Classifying new vulnerabilities failed ({cause})."
        told = list(dict.fromkeys(channels))
        try:
            for user in self.recipients():
                self.mains.post(user, PostedResult(classification=message))
        except Exception as error:  # noqa: BLE001 - the channels are still told.
            logger.warning("Could not post the failure in the chat (%s)", type(error).__name__)
        if told:
            self._record(await self._send(told, Notification(FAILED, message)))

    async def _write(self, classified: ClassifiedEvent) -> tuple[CheckWritingResult | None, str]:
        """Have the checks written, and try each once. Gives what came of it, and what to tell if
        it failed: the classification is told either way."""
        if self.writer is None:
            return None, ""
        try:
            writing = await self.writer.write(classified.for_check_writing())
        except Exception as error:  # noqa: BLE001 - told in the message, by its type only.
            logger.warning("Writing checks failed (%s)", type(error).__name__)
            return None, f"Writing checks failed ({type(error).__name__})."
        for attempt in writing.attempts:
            if attempt.outcome is not CheckWritingOutcome.WRITTEN or attempt.check is None:
                continue
            places = classified.event.affected_by(attempt.advisory_id)
            servers = dict.fromkeys(place.server for place in places)
            try:
                await self.writer.try_out(*attempt.check, servers)
            except Exception as error:  # noqa: BLE001 - the draft is kept, and is tried by hand.
                logger.warning("Trying a draft failed (%s)", type(error).__name__)
        return writing, ""

    async def _kev(self) -> tuple[frozenset[str], list[str]]:
        """The KEV list, downloaded now or else kept before, and what to tell about it."""
        try:
            ids = await self.kev.fetch()
        except AdvisoryError as error:
            logger.warning("Could not update the KEV list: %s", error)
            kept = self.kev_store.load()
            if kept is None:
                return frozenset(), [NO_KEV]
            ids, updated_at = kept
            day = updated_at.astimezone(UTC).date().isoformat()
            return ids, [f"The KEV list could not be downloaded: the one of {day} was used."]
        try:
            self.kev_store.save(ids, datetime.now(UTC))
        except AdvisoryError as error:
            # This run has the list; the next one downloads it again.
            logger.warning("Could not keep the KEV list: %s", error)
        return ids, []

    async def _send(self, channels: list[str], notification: Notification) -> list[Delivery]:
        """Send to every channel. A failure is recorded and raised as NotificationError."""
        try:
            return await send_all(channels, notification)
        except NotificationError as error:
            self._record(error.deliveries)
            raise

    def _record(self, deliveries: Sequence[Delivery]) -> None:
        if self.notifications is not None:
            self.notifications.record(deliveries)


def _nothing_asked(classified: ClassifiedEvent, writing: CheckWritingResult | None) -> bool:
    """Whether a run neither asked a model anything nor left anything it should have asked."""
    result = classified.result
    if result.asked or result.not_asked or classified.without_model:
        return False
    return writing is None or not (writing.attempts or writing.not_asked)


def _outdated(report: ServerReport) -> bool:
    return any(u.reason is UnknownReason.ADVISORIES_OUTDATED for u in report.unknowns)
