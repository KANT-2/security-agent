def test_webhook(send, http_server, monkeypatch):
    monkeypatch.setenv("NOTIFY_WEBHOOK_URL", f"{http_server.url}/hook")
    send("webhook")
    assert http_server.seen == [
        ("/hook", {"title": "1 new vulnerability", "body": "web1: CVE-2024-6387"})
    ]
