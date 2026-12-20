import logging
from collections.abc import Callable, Sequence
from datetime import UTC, date, datetime

from agent.advisories import Advisory, AdvisoryError, AdvisoryStore, KevClient, KevStore
from agent.assistant.classification_message import classification_message
from agent.assistant.classification_run import ClassificationRun
from agent.assistant.classifier import Classifier
from agent.assistant.main_conversations import MainConversations
from agent.assistant.posted_result import PostedResult
from agent.notify import Delivery, Notification, NotificationError, NotificationLog, send_all
from agent.results import ServerReport, UnknownReason
from agent.scan import AdvisoryEvent, AdvisoryEventKind, AdvisoryEventStore, Scanner
from agent.servers import ServerStore

logger = logging.getLogger(__name__)

TITLE = "New vulnerabilities classified"
NO_KEV = (
    "The KEV list could not be downloaded and none was kept before: only new vulnerabilities"
    " were chosen."
)
OUTDATED = "The vulnerability data could not be updated: the data kept before was used."


class ClassificationJob:
    """Classifies the new vulnerabilities on the registered servers and tells the result
    (AGT-05 steps 1-3 and 6). An administrator runs it with `vuln-agent classify` (2026-12-16).

    1. It updates the vulnerability data, with CISA's KEV list, and judges the latest snapshots
       again without connecting (Scanner.reevaluate, CHK-06).
    2. Code chooses the vulnerabilities to ask about and records the event (#63): those found
       that were published after `since`, and those in KEV, MAL- records too (12/16, #49).
    3. The classifier asks the model about each, as many as its round may (#66).
    6. The message code wrote goes to the main conversation of every user who receives results,
       and to the notification channels given (WEB-02, OPS-02).

    The message holds no text a model wrote, so it is the same for every user and nothing is
    written for each one: the model is called once for each vulnerability asked, however many
    users receive the result. It runs apart from the scheduled scan, which never calls a model
    (OPS-01). Writing checks (steps 4 and 5) waits for the check language (CHK-03).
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

    async def run(self, since: date, channels: Sequence[str] = ()) -> ClassificationRun:
        """Classify what is new since the date, tell it, and give back what was done.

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
        )
        self.events.add(event)
        classified = await self.classifier.classify(event)
        message = "\n\n".join([classification_message(classified), *notes])
        users = list(self.recipients())
        result = PostedResult(classification=message)
        for user in users:
            self.mains.post(user, result)
        told = list(dict.fromkeys(channels))
        if told:
            self._record(await self._send(told, Notification(TITLE, message)))
        return ClassificationRun(classified, message, len(users), tuple(told))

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


def _outdated(report: ServerReport) -> bool:
    return any(u.reason is UnknownReason.ADVISORIES_OUTDATED for u in report.unknowns)
