from agent.notify import Notification


def test_slack_shows_server_text_literally(send, http_server, monkeypatch):
    monkeypatch.setenv("SLACK_WEBHOOK_URL", f"{http_server.url}/services/T/B/x")
    send("slack", Notification("알림", "<!channel> <https://evil.example|패치> a&b"))
    text = "*알림*\n&lt;!channel&gt; &lt;https://evil.example|패치&gt; a&amp;b"
    assert http_server.seen == [
        ("/services/T/B/x", {"text": text, "unfurl_links": False, "unfurl_media": False})
    ]


def test_slack_does_not_preview_addresses(send, http_server, monkeypatch):
    # #133: a preview makes Slack request the address before anyone reads the message.
    monkeypatch.setenv("SLACK_WEBHOOK_URL", f"{http_server.url}/services/T/B/x")
    send("slack", Notification("알림", "https://attacker.example/?d=web1"))
    [(_, payload)] = http_server.seen
    assert payload["unfurl_links"] is False
    assert payload["unfurl_media"] is False
