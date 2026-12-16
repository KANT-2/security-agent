from collections.abc import Iterable, Sequence
from datetime import UTC, datetime

from agent.notify.delivery import Delivery
from agent.notify.notification_item import NotificationItem
from agent.notify.notification_item_kind import NotificationItemKind
from agent.notify.sent_notification import SentNotification
from agent.storage import Database


class NotificationLog:
    """Which notifications went to which channel, and whether they arrived (#58, OPS-02).

    Only added, split by the month they were sent in. No webhook address, password, body or
    error message is kept: only the channel's name, the error's type and the items' keys.
    """

    def __init__(self, database: Database) -> None:
        self.database = database

    def record(
        self,
        deliveries: Iterable[Delivery],
        items: Sequence[NotificationItem] = (),
        sent_at: datetime | None = None,
    ) -> None:
        """Record one notification, once for each channel it was sent to."""
        at = sent_at or datetime.now(UTC)
        with self.database.transaction() as connection:
            for delivery in deliveries:
                (notification_id,) = connection.execute(
                    "INSERT INTO notifications (sent_at, channel, outcome, error_kind)"
                    " VALUES (%s, %s, %s, %s) RETURNING id",
                    (
                        at,
                        delivery.channel,
                        "sent" if delivery.sent else "failed",
                        delivery.error_kind,
                    ),
                ).fetchone()
                with connection.cursor() as cursor:
                    cursor.executemany(
                        "INSERT INTO notification_items"
                        " (notification_id, sent_at, seq, server, item_kind, item_key)"
                        " VALUES (%s, %s, %s, %s, %s, %s)",
                        [
                            (notification_id, at, seq, item.server, item.kind, item.key)
                            for seq, item in enumerate(items)
                        ],
                    )

    def recent(self, limit: int = 50) -> list[SentNotification]:
        """The last notifications, newest first."""
        with self.database.transaction() as connection:
            rows = connection.execute(
                "SELECT n.sent_at, n.channel, n.error_kind,"
                " coalesce(array_agg(ARRAY[i.server, i.item_kind, i.item_key] ORDER BY i.seq)"
                " FILTER (WHERE i.seq IS NOT NULL), '{}')"
                " FROM notifications n LEFT JOIN notification_items i"
                " ON i.notification_id = n.id AND i.sent_at = n.sent_at"
                " GROUP BY n.id, n.sent_at ORDER BY n.sent_at DESC, n.id DESC LIMIT %s",
                (limit,),
            ).fetchall()
        return [
            SentNotification(
                sent_at,
                Delivery(channel, error_kind),
                tuple(
                    NotificationItem(server, NotificationItemKind(kind), key)
                    for server, kind, key in items
                ),
            )
            for sent_at, channel, error_kind, items in rows
        ]
