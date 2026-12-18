import os

from agent.notify.notification import Notification
from agent.notify.notification_channel import NotificationChannel
from agent.notify.post_json import post_json
from agent.settings import first_missing


class SlackChannel(NotificationChannel):
    """Slack Incoming Webhook."""

    name = "slack"
    label = "Slack"
    destination = "Slack (the channel linked to the webhook)"

    def missing_setting(self) -> str | None:
        return first_missing("SLACK_WEBHOOK_URL")

    async def send(self, notification: Notification) -> None:
        text = f"*{notification.title}*\n{notification.body}"
        # Scanned servers control parts of the text, so show <!channel> and fake links literally.
        text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        # Slack fetches the addresses in a message to preview them, before anyone reads it (#133).
        payload = {"text": text, "unfurl_links": False, "unfurl_media": False}
        await post_json(self.label, os.environ["SLACK_WEBHOOK_URL"], payload)
