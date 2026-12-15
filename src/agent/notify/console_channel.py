from agent.notify.notification import Notification
from agent.notify.notification_channel import NotificationChannel


class ConsoleChannel(NotificationChannel):
    name = "console"
    label = "Console"
    destination = "standard output of the agent server"

    def missing_setting(self) -> str | None:
        return None

    async def send(self, notification: Notification) -> None:
        print(f"[Notification] {notification.title}\n{notification.body}", flush=True)
