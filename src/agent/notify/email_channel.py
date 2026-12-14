import asyncio
import os
import smtplib
import ssl
from email.message import EmailMessage
from typing import Any

from agent.notify.notification import Notification
from agent.notify.notification_channel import NotificationChannel
from agent.notify.notification_error import NotificationError
from agent.settings import first_missing

TIMEOUT_SECONDS = 10


class EmailChannel(NotificationChannel):
    """SMTP. Port 465 uses implicit TLS, other ports STARTTLS. Never sends unencrypted."""

    name = "email"
    label = "Email"

    @property
    def destination(self) -> str:
        return f"{os.getenv('SMTP_TO', '')} (via {os.getenv('SMTP_HOST', '')})"

    def missing_setting(self) -> str | None:
        return first_missing("SMTP_HOST", "SMTP_FROM", "SMTP_TO")

    async def send(self, notification: Notification) -> None:
        try:
            refused = await asyncio.to_thread(self._send, notification)
        except (smtplib.SMTPException, OSError, ValueError) as error:
            raise NotificationError(
                f"{self.label} delivery failed: {type(error).__name__}"
            ) from None
        if refused:
            raise NotificationError(
                f"{self.label} delivery failed: {len(refused)} recipient(s) refused"
            )

    def _send(self, notification: Notification) -> dict[str, Any]:
        message = EmailMessage()
        message["Subject"] = " ".join(notification.title.split())
        message["From"] = os.environ["SMTP_FROM"]
        message["To"] = os.environ["SMTP_TO"]
        message.set_content(notification.body)

        host, port = os.environ["SMTP_HOST"], int(os.getenv("SMTP_PORT") or 587)
        tls = ssl.create_default_context()
        if port == 465:
            server = smtplib.SMTP_SSL(host, port, timeout=TIMEOUT_SECONDS, context=tls)
        else:
            server = smtplib.SMTP(host, port, timeout=TIMEOUT_SECONDS)
        with server:
            if port != 465:
                server.starttls(context=tls)
            if username := os.getenv("SMTP_USERNAME"):
                server.login(username, os.getenv("SMTP_PASSWORD", ""))
            return server.send_message(message)
