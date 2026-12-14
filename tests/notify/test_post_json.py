import logging

import pytest

from agent.notify import NotificationError


@pytest.mark.parametrize(
    ("name", "setting"), [("slack", "SLACK_WEBHOOK_URL"), ("webhook", "NOTIFY_WEBHOOK_URL")]
)
def test_failed_post_is_reported_without_the_secret_url(
    send, name, setting, http_server, monkeypatch, caplog
):
    caplog.set_level(logging.INFO)
    monkeypatch.setenv(setting, f"{http_server.url}/secret-token")
    for http_server.status in (302, 307, 404, 500):
        with pytest.raises(NotificationError, match=f"HTTP {http_server.status}") as error:
            send(name)
        assert "secret-token" not in str(error.value)
    assert {path for path, _ in http_server.seen} == {"/secret-token"}, "followed a redirect"

    for url in ("http://127.0.0.1:1/secret-token", "secret-token", "http://[secret-token"):
        monkeypatch.setenv(setting, url)
        with pytest.raises(NotificationError) as error:
            send(name)
        assert "secret-token" not in str(error.value)
    assert "secret-token" not in caplog.text
