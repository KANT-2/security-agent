def test_webhook(send, http_server, monkeypatch):
    monkeypatch.setenv("NOTIFY_WEBHOOK_URL", f"{http_server.url}/hook")
    send("webhook")
    assert http_server.seen == [
        ("/hook", {"title": "새 취약점 1건", "body": "web1: CVE-2024-6387"})
    ]
