import asyncio
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

import pytest

from agent.notify import Notification, get_channel


@pytest.fixture
def notification():
    return Notification("1 new vulnerability", "web1: CVE-2024-6387")


@pytest.fixture
def send(notification):
    """A function that sends a notification through one channel."""

    def send(name, message=notification):
        asyncio.run(get_channel(name).send(message))

    return send


@pytest.fixture
def http_server():
    """A server that records requests and replies with `status`. Redirects point to /moved."""

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            server.seen.append((self.path, json.loads(body)))
            self.send_response(server.status)
            self.send_header("Location", "/moved")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):
            server.seen.append((self.path, None))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    server.seen, server.status = [], 200
    server.url = f"http://127.0.0.1:{server.server_port}"
    Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()
