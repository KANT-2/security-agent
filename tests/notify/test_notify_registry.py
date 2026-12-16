import asyncio

import pytest

from agent.notify import (
    CHANNELS,
    Delivery,
    NotificationChannel,
    NotificationError,
    available_channels,
    get_channel,
    send_all,
)
from agent.notify.console_channel import ConsoleChannel


def test_only_configured_channels_are_offered(monkeypatch):
    assert list(CHANNELS) == ["email", "slack", "webhook", "console"]
    assert [c.name for c in available_channels()] == ["console"]
    with pytest.raises(ValueError, match="SLACK_WEBHOOK_URL"):
        get_channel("slack")
    with pytest.raises(ValueError, match="Unknown notification channel 'fax'"):
        get_channel("fax")

    monkeypatch.setenv("SMTP_HOST", "mail.internal")
    monkeypatch.setenv("SMTP_FROM", "agent@example.com")
    with pytest.raises(ValueError, match="SMTP_TO"):
        get_channel("email")
    monkeypatch.setenv("SMTP_TO", "ops@example.com")
    monkeypatch.setenv("NOTIFY_WEBHOOK_URL", "https://user:pw@hooks.internal:8443/secret-token")
    assert {c.name: c.destination for c in available_channels()} == {
        "email": "ops@example.com (via mail.internal)",
        "webhook": "https://hooks.internal:8443",
        "console": "standard output of the agent server",
    }


def test_new_channel_needs_only_the_interface(send, notification, monkeypatch):
    sent = []

    class Custom(NotificationChannel):
        name, label, destination = "custom", "사내 메신저", "사내망"

        def missing_setting(self):
            return None

        async def send(self, notification):
            sent.append(notification)

    monkeypatch.setitem(CHANNELS, "custom", Custom())
    assert "custom" in [c.name for c in available_channels()]
    send("custom")
    assert sent == [notification]


def test_incomplete_channel_cannot_be_created():
    class Incomplete(NotificationChannel):
        name, label, destination = "x", "x", "x"

        def missing_setting(self):
            return None

    with pytest.raises(TypeError, match="send"):
        Incomplete()


def test_send_all_sends_at_the_same_time(notification, monkeypatch):
    sent = []

    async def run():
        # Passes only once all three have started; sending one by one would hang on the first.
        everyone_started = asyncio.Barrier(3)

        class Waiting(ConsoleChannel):
            async def send(self, notification):
                await everyone_started.wait()
                sent.append(notification)

        for name in ("a", "b", "c"):
            monkeypatch.setitem(CHANNELS, name, Waiting())
        await asyncio.wait_for(send_all(["a", "b", "c", "a"], notification), timeout=5)

    asyncio.run(run())
    assert sent == [notification] * 3


def test_send_all_continues_after_failures(notification, http_server, monkeypatch, capsys):
    class Broken(ConsoleChannel):
        async def send(self, notification):
            raise RuntimeError("secret-token")

    monkeypatch.setitem(CHANNELS, "broken", Broken())
    monkeypatch.setenv("NOTIFY_WEBHOOK_URL", f"{http_server.url}/hook")
    http_server.status = 500

    with pytest.raises(NotificationError) as error:
        asyncio.run(send_all(["webhook", "slack", "broken", "fax", "console"], notification))

    assert str(error.value).split("; ") == [
        "Webhook delivery failed: HTTP 500",
        "Set SLACK_WEBHOOK_URL to use Slack",
        "broken delivery failed: RuntimeError",
        "Unknown notification channel 'fax'. Available: email, slack, webhook, console, broken",
    ]
    assert "CVE-2024-6387" in capsys.readouterr().out
    # Channel by channel, with only the error's type (OPS-02).
    assert error.value.deliveries == (
        Delivery("webhook", "NotificationError"),
        Delivery("slack", "ValueError"),
        Delivery("broken", "RuntimeError"),
        Delivery("fax", "ValueError"),
        Delivery("console"),
    )


def test_send_all_tells_how_each_channel_went(notification, capsys):
    deliveries = asyncio.run(send_all(["console"], notification))
    assert deliveries == [Delivery("console")]
    assert deliveries[0].sent


def test_send_all_needs_a_channel(notification):
    with pytest.raises(ValueError, match="at least one"):
        asyncio.run(send_all([], notification))
