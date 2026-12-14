import os
from urllib.parse import urlsplit

from agent.notify.notification import Notification
from agent.notify.notification_channel import NotificationChannel
from agent.notify.post_json import post_json
from agent.settings import first_missing


class WebhookChannel(NotificationChannel):
    """POSTs {"title": ..., "body": ...} as JSON to the configured URL."""

    name = "webhook"
    label = "Webhook"

    @property
    def destination(self) -> str:
        # The path and credentials may contain tokens, so leave them out.
        url = urlsplit(os.getenv("NOTIFY_WEBHOOK_URL", ""))
        return f"{url.scheme}://{url.netloc.rpartition('@')[2]}"

    def missing_setting(self) -> str | None:
        return first_missing("NOTIFY_WEBHOOK_URL")

    async def send(self, notification: Notification) -> None:
        payload = {"title": notification.title, "body": notification.body}
        await post_json(self.label, os.environ["NOTIFY_WEBHOOK_URL"], payload)
