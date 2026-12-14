import smtplib

import pytest

from agent.notify import Notification, NotificationError


class FakeSMTP:
    """A stand-in for smtplib.SMTP that records the order of calls."""

    def __init__(self, host, port, **kwargs):
        FakeSMTP.calls = [("connect", host, port)]

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def starttls(self, context):
        assert context.check_hostname, "server certificate is not verified"
        self.calls.append(("starttls",))

    def login(self, username, password):
        self.calls.append(("login", username, password))

    def send_message(self, message):
        self.calls.append(("send", message))
        return {a: (550, b"") for a in message["To"].split(", ") if a.startswith("bad")}


@pytest.fixture
def smtp(monkeypatch):
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    monkeypatch.setenv("SMTP_HOST", "mail.internal")
    monkeypatch.setenv("SMTP_FROM", "agent@example.com")
    monkeypatch.setenv("SMTP_TO", "ops@example.com")


def test_email_encrypts_before_login(send, smtp, monkeypatch):
    monkeypatch.setenv("SMTP_USERNAME", "agent")
    monkeypatch.setenv("SMTP_PASSWORD", "pw")
    send("email", Notification("새 취약점\r\nBcc: x@evil.example", "web1: 본문"))

    *steps, (_, message) = FakeSMTP.calls
    assert steps == [("connect", "mail.internal", 587), ("starttls",), ("login", "agent", "pw")]
    assert message["Subject"] == "새 취약점 Bcc: x@evil.example"
    assert message["Bcc"] is None
    assert message["To"] == "ops@example.com"
    assert message.get_content() == "web1: 본문\n"


def test_email_failure_is_reported(send, smtp, monkeypatch):
    monkeypatch.setenv("SMTP_TO", "ops@example.com, bad@example.com")
    with pytest.raises(NotificationError, match=r"1 recipient\(s\) refused"):
        send("email")

    def no_starttls(self, context):
        raise smtplib.SMTPNotSupportedError

    monkeypatch.setattr(FakeSMTP, "starttls", no_starttls)
    with pytest.raises(NotificationError, match="SMTPNotSupportedError"):
        send("email")
    assert FakeSMTP.calls == [("connect", "mail.internal", 587)], "sent without encryption"
