from dataclasses import dataclass

from agent.notify.notification_item_kind import NotificationItemKind


@dataclass(frozen=True)
class NotificationItem:
    """One thing a notification told, named by a key such as an advisory id, not its text."""

    server: str
    kind: NotificationItemKind
    key: str
