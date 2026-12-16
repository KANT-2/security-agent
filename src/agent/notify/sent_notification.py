from dataclasses import dataclass
from datetime import datetime

from agent.notify.delivery import Delivery
from agent.notify.notification_item import NotificationItem


@dataclass(frozen=True)
class SentNotification:
    """A notification as recorded: where it went, whether it arrived and what it was about."""

    sent_at: datetime
    delivery: Delivery
    items: tuple[NotificationItem, ...] = ()
