from abc import ABC, abstractmethod

from agent.notify.notification import Notification


class NotificationChannel(ABC):
    name: str
    label: str

    @property
    @abstractmethod
    def destination(self) -> str:
        """Where vulnerability data is sent. Shown when the user picks a channel."""

    @abstractmethod
    def missing_setting(self) -> str | None:
        """Name of a required environment variable that is unset, or None if ready to use."""

    @abstractmethod
    async def send(self, notification: Notification) -> None:
        """Send the notification. Raises NotificationError if it cannot be delivered."""
