"""The available channels and how to send through them."""

import asyncio
from collections.abc import Iterable

from agent.notify.console_channel import ConsoleChannel
from agent.notify.delivery import Delivery
from agent.notify.email_channel import EmailChannel
from agent.notify.notification import Notification
from agent.notify.notification_channel import NotificationChannel
from agent.notify.notification_error import NotificationError
from agent.notify.slack_channel import SlackChannel
from agent.notify.webhook_channel import WebhookChannel

CHANNELS: dict[str, NotificationChannel] = {
    channel.name: channel
    for channel in (
        EmailChannel(),
        SlackChannel(),
        WebhookChannel(),
        ConsoleChannel(),
    )
}


def available_channels() -> list[NotificationChannel]:
    """Channels that are configured and can be offered to the user."""
    return [channel for channel in CHANNELS.values() if channel.missing_setting() is None]


def get_channel(name: str) -> NotificationChannel:
    channel = CHANNELS.get(name)
    if channel is None:
        raise ValueError(f"Unknown notification channel {name!r}. Available: {', '.join(CHANNELS)}")
    if missing := channel.missing_setting():
        raise ValueError(f"Set {missing} to use {channel.label}")
    return channel


async def send_all(names: Iterable[str], notification: Notification) -> list[Delivery]:
    """Send to all the given channels at the same time, and tell how each went.

    A failing channel does not stop the others. Once all have finished, the failures are raised
    together as one NotificationError, which carries the deliveries of every channel.
    """
    names = list(dict.fromkeys(names))
    if not names:
        raise ValueError("Choose at least one notification channel")

    async def send(name: str) -> None:
        await get_channel(name).send(notification)

    results = await asyncio.gather(*(send(name) for name in names), return_exceptions=True)
    failures = []
    deliveries = []
    for name, result in zip(names, results, strict=True):
        if isinstance(result, NotificationError | ValueError):
            failures.append(str(result))
        elif result is not None:
            # Messages of unexpected errors may contain secrets, so keep only the type.
            failures.append(f"{name} delivery failed: {type(result).__name__}")
        deliveries.append(Delivery(name, type(result).__name__ if result is not None else ""))
    if failures:
        raise NotificationError("; ".join(failures), deliveries=deliveries)
    return deliveries
