"""WEB-01: in production the page needs signing in with a password and an authenticator app.

Every API but signing in needs a session, the administrator's APIs an administrator, and each
user sees only their own conversations and settings.
"""

import asyncio
import base64
import threading
from datetime import timedelta
from unittest.mock import create_autospec

import httpx
import pytest
import segno
from fastapi.testclient import TestClient
from langchain_core.messages import AIMessage

from agent.access import RootGrantStore
from agent.application import Application
from agent.users import PasswordHasher, Role, Totp, UserAction, UserStatus
from agent.web import create_app
from agent.web.page_access import BROWSER_COOKIE, SESSION_COOKIE

GUARD = {"X-Vuln-Agent": "1"}
TERMINAL = "00000000-0000-4000-8000-000000000000"
PASSWORD = "correct horse battery"
NEW_PASSWORD = "staple of another horse"


@pytest.fixture
def application(tmp_path, database, empty_database):
    application = Application(tmp_path, database)
    # The default cost is for real passwords; the tests only need it to be argon2id.
    application.authenticator.hasher = PasswordHasher(time_cost=1, memory_cost=1024)
    return application


@pytest.fixture
def admin(application):
    return application.users.create_admin("admin")


def page(application, **options):
    # Over HTTPS, as through the proxy in front: the session cookie is Secure.
    app = create_app(application, hosts=["testserver"], **options)
    return TestClient(app, base_url="https://testserver", headers=GUARD)


def signed_in(application, user):
    client = page(application)
    client.cookies.set(SESSION_COOKIE, application.sessions.start(user.id))
    return client


def approved(application, admin, login):
    return application.users.approve(application.users.sign_up(login).id, admin.id)


class App:
    """An authenticator app set up from the page's QR code."""

    def __init__(self, enrollment):
        self.token = enrollment["token"]
        secret = enrollment["secret"]
        self.totp = Totp(base64.b32decode(secret + "=" * (-len(secret) % 8)))

    def now(self):
        return self.totp.code(self.totp.step())

    def next(self):
        return self.totp.code(self.totp.step() + 1)


def enroll(client, login):
    response = client.post("/api/auth/enroll", json={"login": login})
    assert response.status_code == 200
    return response.json()


def test_every_api_but_signing_in_needs_a_session(application):
    client = page(application)
    paths = client.app.openapi()["paths"]
    assert len(paths) > 20
    for template, operations in paths.items():
        path = template.format(
            thread_id="t1",
            name="web1",
            version=1,
            fact="f",
            user_id=1,
            address="a",
            advisory_id="GHSA-1",
            suppression_id=1,
            command_id=1,
            terminal_id=TERMINAL,
        )
        for method in operations:
            status = client.request(method.upper(), path).status_code
            if template.startswith("/api/auth"):
                assert status != 401, (method, template)
            else:
                assert status == 401, (method, template)
    assert client.get("/api/auth").json() == {"production": True, "user": None}


def test_a_user_signs_up_with_the_qr_code_waits_and_signs_in(application, admin):
    client = page(application)
    enrollment = enroll(client, "kim")
    # The QR code holds the otpauth address of the shown secret, as a full QR code that apps
    # such as Google Authenticator read.
    uri = (
        f"otpauth://totp/vuln-agent%3Akim?secret={enrollment['secret']}&issuer=vuln-agent&digits=6"
    )
    expected = segno.make_qr(uri, error="m")
    assert not expected.is_micro
    assert enrollment["qr"] == [
        "".join("1" if module else "0" for module in row) for row in expected.matrix
    ]
    size = len(enrollment["qr"])
    assert size >= 21 and (size - 17) % 4 == 0
    assert all(len(row) == size and set(row) <= {"0", "1"} for row in enrollment["qr"])

    app = App(enrollment)
    response = client.post(
        "/api/auth/sign-up",
        json={"login": "kim", "password": PASSWORD, "token": app.token, "code": app.now()},
    )
    assert response.status_code == 201
    codes = response.json()["codes"]
    assert len(codes) == 10

    # Waiting for approval: said only once everything was right.
    form = {"login": "kim", "password": PASSWORD, "code": codes[0]}
    refused = client.post("/api/auth/sign-in", json=form)
    assert refused.status_code == 403
    assert refused.json()["outcome"] == "pending"

    kim = application.users.find("kim")
    signed_in(application, admin).post(f"/api/users/{kim.id}/approve")
    response = client.post(
        "/api/auth/sign-in", json={"login": "kim", "password": PASSWORD, "code": app.next()}
    )
    assert response.status_code == 200
    assert response.json() == {"production": True, "user": {"login": "kim", "admin": False}}
    session, browser = response.headers.get_list("set-cookie")
    assert session.startswith(SESSION_COOKIE) and browser.startswith(BROWSER_COOKIE)
    for cookie, path in ((session, "/"), (browser, "/api/auth")):
        for attribute in ("HttpOnly", "SameSite=strict", "Secure", f"Path={path};"):
            assert attribute.lower() in cookie.lower()
    assert client.get("/api/auth").json()["user"] == {"login": "kim", "admin": False}
    assert client.get("/api/settings").status_code == 200

    assert client.post("/api/auth/sign-out").status_code == 204
    assert client.get("/api/auth").json()["user"] is None
    assert client.get("/api/settings").status_code == 401


def test_a_refused_sign_in_says_only_whether_to_wait(application, admin):
    client = page(application)
    wrong = {"login": "admin", "password": PASSWORD, "code": "000000"}
    for _ in range(5):
        response = client.post("/api/auth/sign-in", json=wrong)
        assert response.status_code == 401
        assert response.json() == {
            "detail": "The login, password or code is wrong",
            "outcome": "wrong",
        }
    locked = client.post("/api/auth/sign-in", json=wrong)
    assert locked.status_code == 429
    assert locked.json()["outcome"] == "locked"
    # Unknown logins are told the same.
    nobody = {"login": "nobody", "password": PASSWORD, "code": "000000"}
    assert client.post("/api/auth/sign-in", json=nobody).json()["outcome"] == "wrong"


def test_a_browser_that_got_in_before_is_not_locked_by_others(application, admin):
    mine = page(application)
    code = application.authenticator.setup_code(admin.id, actor=None)
    app = App(enroll(mine, "admin"))
    form = {"login": "admin", "setup_code": code, "password": PASSWORD}
    done = mine.post("/api/auth/set-up", json={**form, "token": app.token, "code": app.now()})
    codes = done.json()["codes"]

    theirs = page(application)
    wrong = {"login": "admin", "password": "wrong password!", "code": "000000"}
    statuses = [theirs.post("/api/auth/sign-in", json=wrong).status_code for _ in range(6)]
    assert statuses == [401] * 5 + [429]
    # Set up here, then signed in here: known both times, and after signing out as well.
    for code in codes[:2]:
        right = {"login": "admin", "password": PASSWORD, "code": code}
        assert theirs.post("/api/auth/sign-in", json=right).status_code == 429
        assert mine.post("/api/auth/sign-in", json=right).status_code == 200
        assert mine.post("/api/auth/sign-out").status_code == 204
    # The cookie alone opens nothing.
    assert mine.cookies.get(BROWSER_COOKIE)
    assert mine.get("/api/settings").status_code == 401


def test_the_page_answers_while_many_sign_in(application, monkeypatch):
    """Anyone can ask for password checks, which are slow and take much memory on purpose."""
    release, running, most = threading.Event(), [], []

    def slow(login, password, code, browser=None):
        running.append(login)
        most.append(len(running))
        release.wait(10)
        running.pop()
        raise ValueError("done")

    monkeypatch.setattr(application.authenticator, "sign_in", slow)
    app = create_app(application, hosts=["testserver"])

    async def crowd():
        transport = httpx.ASGITransport(app)
        async with httpx.AsyncClient(
            transport=transport, base_url="https://testserver", headers=GUARD, timeout=20
        ) as client:
            form = {"login": "kim", "password": PASSWORD, "code": "000000"}
            signing = [
                asyncio.create_task(client.post("/api/auth/sign-in", json=form)) for _ in range(60)
            ]
            while len(running) < 4 or sum(task.done() for task in signing) < 16:
                await asyncio.sleep(0.01)
            page = await client.get("/api/auth")
            release.set()
            return page, await asyncio.gather(*signing)

    page_answer, answers = asyncio.run(asyncio.wait_for(crowd(), 10))
    assert page_answer.status_code == 200
    assert max(most) == 4
    # 4 run and 40 wait; the rest are told to come back.
    refused = [answer for answer in answers if answer.status_code == 503]
    assert len(refused) == 16
    assert {answer.json()["code"] for answer in refused} == {"sign_in_busy"}


def test_sign_up_and_set_up_say_what_to_fix(application):
    client = page(application)
    app = App(enroll(client, "kim"))
    short = {"login": "kim", "password": "short", "token": app.token, "code": app.now()}
    response = client.post("/api/auth/sign-up", json=short)
    assert response.status_code == 400
    assert "12" in response.json()["detail"]
    assert response.json()["code"] == "password_length"
    mistyped = {"login": "kim", "password": PASSWORD, "token": app.token, "code": "12345"}
    response = client.post("/api/auth/sign-up", json=mistyped)
    assert (response.status_code, response.json()["code"]) == (400, "code_mismatch")
    other = {"login": "kim", "password": PASSWORD, "token": "not a token", "code": app.now()}
    response = client.post("/api/auth/sign-up", json=other)
    assert (response.status_code, response.json()["code"]) == (400, "enrollment_expired")
    # Changes need the page's header, signing in too.
    bare = TestClient(client.app, base_url="https://testserver")
    assert bare.post("/api/auth/enroll", json={"login": "kim"}).status_code == 403


def test_ordinary_users_have_conversations_and_results_but_no_administrator_apis(
    application, admin
):
    kim = signed_in(application, approved(application, admin, "kim"))
    refused = [
        ("GET", "/api/servers"),
        ("POST", "/api/servers/host-key"),
        ("DELETE", "/api/servers/web1"),
        ("POST", "/api/servers/web1/root/f"),
        ("POST", "/api/servers/web1/sshd-settings"),
        ("POST", "/api/servers/web1/containers"),
        ("POST", "/api/servers/web1/libraries"),
        ("GET", "/api/checks/drafts"),
        ("GET", "/api/checks/in-use"),
        ("GET", "/api/checks/ports/1/trials"),
        ("POST", "/api/checks/ports/1/try"),
        ("POST", "/api/checks/ports/1/activate"),
        ("POST", "/api/checks/ports/1/dismiss"),
        ("POST", "/api/checks/ports/1/deactivate"),
        ("GET", "/api/users"),
        ("POST", f"/api/users/{admin.id}/disable"),
        ("POST", f"/api/users/{admin.id}/setup-code"),
        ("GET", "/api/classifications"),
        ("GET", "/api/classifications/CVE-2026-1"),
        ("POST", "/api/classifications/CVE-2026-1/decision"),
        ("POST", "/api/classifications/CVE-2026-1/ask-again"),
        ("GET", "/api/overview"),
        ("GET", "/api/overview/places"),
        ("GET", "/api/servers/web1/fixes"),
        ("POST", "/api/suppressions/together"),
        ("POST", "/api/suppressions/revoke"),
        ("GET", "/api/suppressions"),
        ("GET", "/api/suppressions/open-results"),
        ("POST", "/api/suppressions"),
        ("GET", "/api/suppressions/lowered"),
        ("POST", "/api/suppressions/lowered"),
        ("POST", "/api/suppressions/1/revoke"),
        ("POST", "/api/chat/work"),
        ("GET", "/api/servers/web1/scan"),
        ("POST", "/api/servers/web1/scan"),
        ("GET", "/api/servers/web1/results"),
        ("GET", "/api/servers/web1/history"),
        ("GET", "/api/servers/web1/collected"),
        ("GET", "/api/servers/web1/work-account"),
        ("POST", "/api/servers/web1/work-account"),
        ("DELETE", "/api/servers/web1/work-account"),
        ("POST", "/api/servers/web1/work-account/unlock"),
        ("POST", "/api/servers/web1/work-account/lock"),
        ("GET", "/api/servers/web1/commands"),
        ("GET", "/api/servers/web1/runbooks"),
        ("GET", "/api/servers/web1/runbook"),
        ("POST", "/api/servers/web1/runbook/commands"),
        ("POST", "/api/servers/web1/runbook/explanation"),
        ("GET", "/api/commands/1"),
        ("POST", "/api/commands/1/run"),
        ("POST", "/api/commands/1/deny"),
        ("GET", "/api/commands/1/output"),
        ("POST", "/api/commands/1/send"),
        ("POST", "/api/servers/web1/terminals"),
        ("GET", f"/api/terminals/{TERMINAL}/output"),
        ("POST", f"/api/terminals/{TERMINAL}/input"),
        ("POST", f"/api/terminals/{TERMINAL}/size"),
        ("DELETE", f"/api/terminals/{TERMINAL}"),
    ]
    for method, path in refused:
        assert kim.request(method, path, json={}).status_code == 403, path
    for path in (
        "/api/chat",
        "/api/chat/main",
        "/api/settings",
        "/api/models",
        "/api/checks",
        "/api/vulnerabilities?id=CVE-2026-1",
    ):
        assert kim.get(path).status_code == 200, path
    assert kim.get("/api/auth").json()["user"] == {"login": "kim", "admin": False}


def test_each_user_sees_only_their_own_conversations(application, admin, add_model):
    model = add_model("a", AIMessage("Hello"), AIMessage("Hi again"))
    kim = signed_in(application, approved(application, admin, "kim"))
    lee = signed_in(application, approved(application, admin, "lee"))
    thread = kim.post("/api/chat").json()["id"]
    sent = kim.post(f"/api/chat/{thread}/messages", json={"model": model, "text": "Is web1 up?"})
    assert sent.status_code == 200
    assert [c["thread_id"] for c in kim.get("/api/chat").json()] == [thread]
    assert application.conversation_records.get(thread).title == "Is web1 up?"

    # To another user it is a conversation that does not exist.
    assert lee.get("/api/chat").json() == []
    assert lee.get(f"/api/chat/{thread}").status_code == 404
    assert lee.delete(f"/api/chat/{thread}").status_code == 404
    message = {"model": model, "text": "Show me"}
    assert lee.post(f"/api/chat/{thread}/messages", json=message).status_code == 404
    assert lee.post(f"/api/chat/{thread}/retry", json={"model": model}).status_code == 404
    resume = {"model": model, "answers": {}}
    assert lee.post(f"/api/chat/{thread}/resume", json=resume).status_code == 404
    # A thread the page did not make for anyone is nobody's.
    assert kim.post("/api/chat/made-up/messages", json=message).status_code == 404

    assert kim.get(f"/api/chat/{thread}").status_code == 200
    assert (
        kim.get("/api/chat/main").json()["thread_id"]
        != lee.get("/api/chat/main").json()["thread_id"]
    )
    lee.post("/api/settings/results", json={"receive": False})
    assert kim.get("/api/settings").json()["receive_results"] is True
    assert kim.delete(f"/api/chat/{thread}").status_code == 204
    assert kim.get("/api/chat").json() == []


def test_results_go_to_every_approved_user_who_receives_them(application, admin):
    """WEB-02: but not to those waiting, disabled or who stopped them."""
    kim = approved(application, admin, "kim")
    lee = approved(application, admin, "lee")
    application.users.sign_up("park")
    application.users.disable(lee.id, admin.id)
    assert application.result_recipients() == [admin.id, kim.id]
    application.result_deliveries.choose(admin.id, False)
    assert application.result_recipients() == [kim.id]


def test_administrators_approve_disable_and_set_roles(application, admin):
    client = signed_in(application, admin)
    kim = application.users.sign_up("kim")
    listed = {user["login"]: user for user in client.get("/api/users").json()}
    assert listed["kim"]["status"] == "pending"
    assert listed["kim"]["can_sign_in"] is False

    assert client.post(f"/api/users/{kim.id}/approve").json()["status"] == "approved"
    role = client.post(f"/api/users/{kim.id}/role", json={"role": "admin"})
    assert role.json()["role"] == "admin"
    session = signed_in(application, application.users.get(kim.id))
    assert session.get("/api/users").status_code == 200

    assert client.post(f"/api/users/{kim.id}/disable").json()["status"] == "disabled"
    # Their session stops working at once.
    assert session.get("/api/settings").status_code == 401
    events = [(e.action, e.actor_id) for e in application.users.events(kim.id)]
    assert events[1:] == [
        (UserAction.APPROVE, admin.id),
        (UserAction.ROLE, admin.id),
        (UserAction.DISABLE, admin.id),
    ]
    # The last administrator is kept.
    refused = client.post(f"/api/users/{admin.id}/role", json={"role": Role.USER.value})
    assert refused.status_code == 400


def test_a_setup_code_sets_a_new_password_and_app_and_ends_sessions(application, admin):
    kim = approved(application, admin, "kim")
    old = signed_in(application, kim)
    made = signed_in(application, admin).post(f"/api/users/{kim.id}/setup-code").json()
    assert (made["login"], made["hours"]) == ("kim", 24)

    client = page(application)
    app = App(enroll(client, "kim"))
    form = {
        "login": "kim",
        "setup_code": made["code"],
        "password": NEW_PASSWORD,
        "token": app.token,
        "code": app.now(),
    }
    response = client.post("/api/auth/set-up", json=form)
    assert response.status_code == 200
    assert len(response.json()["codes"]) == 10
    assert old.get("/api/settings").status_code == 401
    # Used once.
    assert client.post("/api/auth/set-up", json=form).json()["outcome"] == "wrong"
    signed = client.post(
        "/api/auth/sign-in", json={"login": "kim", "password": NEW_PASSWORD, "code": app.next()}
    )
    assert signed.status_code == 200
    assert application.users.get(kim.id).status is UserStatus.APPROVED


def test_administrator_decisions_record_who_made_them(application, admin, monkeypatch):
    grants = create_autospec(RootGrantStore, instance=True)
    monkeypatch.setattr(application, "grants", grants)
    monkeypatch.setattr(application.servers, "get", lambda name: type("S", (), {"name": name}))
    client = signed_in(application, admin)
    response = client.post("/api/servers/web1/sshd-settings", json={"decision": "always"})
    assert response.status_code == 200
    assert grants.decide.call_args.kwargs == {"actor": admin.id}


def test_the_main_conversation_stream_ends_with_the_session(application, admin, monkeypatch):
    kim = approved(application, admin, "kim")
    client = signed_in(application, kim)
    pauses = []

    async def pause(seconds):
        pauses.append(seconds)
        if len(pauses) == 1:
            application.users.disable(kim.id, admin.id)
        return len(pauses) < 3

    monkeypatch.setattr("agent.web.chat_routes._pause", pause)
    response = client.get("/api/chat/main/events")
    kinds = [
        line.split(": ", 1)[1] for line in response.text.splitlines() if line.startswith("event")
    ]
    assert kinds == ["main", "error"]
    assert "Sign in" in response.text


def test_sessions_last_twelve_hours(application):
    assert application.sessions.lifetime == timedelta(hours=12)
