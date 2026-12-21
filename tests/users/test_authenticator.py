"""WEB-01: users sign in with a password and an authenticator app, both required."""

import base64
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import psycopg
import pytest

from agent.users import (
    Authenticator,
    BrowserStore,
    CredentialStore,
    LoginAttemptLog,
    LoginOutcome,
    PasswordHasher,
    SecretBox,
    SignInError,
    Totp,
    UserError,
    UserStatus,
)

PASSWORD = "correct horse battery"
NEW_PASSWORD = "staple of another horse"
WRONG = "The login, password or code is wrong"


@pytest.fixture
def credentials(database):
    return CredentialStore(database)


@pytest.fixture
def auth(users, sessions, credentials, database, tmp_path):
    return Authenticator(
        users,
        credentials,
        sessions,
        LoginAttemptLog(database),
        BrowserStore(database),
        SecretBox(tmp_path / "otp.key"),
        PasswordHasher(time_cost=1, memory_cost=1024),
    )


class App:
    """The authenticator app of one user: the codes of the step now and the next."""

    def __init__(self, auth, login):
        self.enrollment = auth.enroll(login)
        self.totp = Totp(
            base64.b32decode(self.enrollment.secret + "=" * (-len(self.enrollment.secret) % 8))
        )

    def now(self):
        return self.totp.code(self.totp.step())

    def next(self):
        return self.totp.code(self.totp.step() + 1)


def sign_up(auth, login="kim", password=PASSWORD):
    app = App(auth, login)
    signed = auth.sign_up(login, password, app.enrollment.token, app.now())
    return signed, app


def attempts(database):
    with database.transaction() as connection:
        return connection.execute(
            "SELECT login, outcome, detail FROM login_attempts ORDER BY id"
        ).fetchall()


def test_a_user_signs_up_waits_for_approval_and_then_signs_in(auth, users, sessions, admin):
    signed, app = sign_up(auth)
    assert signed.user.status is UserStatus.PENDING
    assert len(signed.recovery_codes) == 10
    assert len(set(signed.recovery_codes)) == 10
    with pytest.raises(SignInError, match="not approved") as waiting:
        auth.sign_in("kim", PASSWORD, app.next())
    assert waiting.value.outcome is LoginOutcome.PENDING

    users.approve(signed.user.id, actor=admin.id)
    # That code was spent by the attempt above, so a recovery code signs in now.
    with pytest.raises(SignInError, match=WRONG):
        auth.sign_in("kim", PASSWORD, app.next())
    token = auth.sign_in("kim", PASSWORD, signed.recovery_codes[0])
    assert sessions.user(token).login == "kim"


def test_the_app_is_saved_only_with_a_code_it_made(auth, users):
    app = App(auth, "kim")
    with pytest.raises(UserError, match="does not match"):
        auth.sign_up(
            "kim", PASSWORD, app.enrollment.token, "000000" if app.now() != "000000" else "111111"
        )
    with pytest.raises(UserError, match="not made here"):
        auth.sign_up("kim", PASSWORD, "%%%", app.now())
    with pytest.raises(UserError, match="12 to 128"):
        auth.sign_up("kim", "short", app.enrollment.token, app.now())
    assert users.all() == []


def test_an_app_setup_expires(auth, monkeypatch):
    app = App(auth, "kim")
    later = time.time() + 16 * 60
    monkeypatch.setattr(auth.box, "clock", lambda: later)
    with pytest.raises(UserError, match="expired or was not made here"):
        auth.sign_up("kim", PASSWORD, app.enrollment.token, app.now())


def test_a_taken_login_saves_nothing(auth, users, database):
    sign_up(auth)
    with pytest.raises(UserError, match="taken"):
        sign_up(auth)
    with database.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM user_credentials").fetchone() == (1,)


@pytest.fixture
def kim(auth, users, admin):
    signed, app = sign_up(auth)
    users.approve(signed.user.id, actor=admin.id)
    return signed, app


def test_every_wrong_part_gets_the_same_answer(auth, kim, database):
    """Nothing tells which logins exist or which part was wrong; the record does."""
    _, app = kim
    for login, password, code in [
        ("kim", "wrong password!", app.next()),
        ("kim", PASSWORD, "000000" if app.next() != "000000" else "111111"),
        ("lee", PASSWORD, app.next()),
        ("Not A Login", PASSWORD, app.next()),
    ]:
        with pytest.raises(SignInError) as failed:
            auth.sign_in(login, password, code)
        assert str(failed.value) == WRONG
    assert attempts(database) == [
        ("kim", "wrong", "password"),
        ("kim", "wrong", "code"),
        ("lee", "wrong", "no user"),
        (None, "wrong", "no user"),
    ]


def test_a_code_signs_in_once(auth, kim):
    _, app = kim
    auth.sign_in("kim", PASSWORD, app.next())
    with pytest.raises(SignInError, match=WRONG):
        auth.sign_in("kim", PASSWORD, app.next())
    # Nor does an earlier step's code, once a later one was taken.
    with pytest.raises(SignInError, match=WRONG):
        auth.sign_in("kim", PASSWORD, app.now())


def test_a_recovery_code_signs_in_once_instead_of_the_app(auth, kim, credentials, database):
    signed, _ = kim
    code = signed.recovery_codes[3]
    assert auth.sign_in("kim", PASSWORD, code.lower())
    with pytest.raises(SignInError, match=WRONG):
        auth.sign_in("kim", PASSWORD, code)
    assert credentials.recovery_codes_left(credentials.current(signed.user.id).id) == 9
    assert attempts(database)[-2:] == [
        ("kim", "signed in", "recovery code"),
        ("kim", "wrong", "recovery code"),
    ]


@pytest.mark.parametrize("join", ["\n", " ", "", "\r\n"])
def test_the_recovery_codes_pasted_together_spend_the_first_one_not_used(
    auth, kim, credentials, database, join
):
    """The page saves the codes one a line, and browsers paste them in one line with spaces,
    without them, or as they were."""
    signed, _ = kim
    pasted = join.join(signed.recovery_codes) + join
    credential = credentials.current(signed.user.id).id
    assert auth.sign_in("kim", PASSWORD, signed.recovery_codes[0])
    assert auth.sign_in("kim", PASSWORD, pasted)
    assert auth.sign_in("kim", PASSWORD, pasted.lower())
    assert credentials.recovery_codes_left(credential) == 7
    # Codes 1 and 2 went, so the list now spends code 3, and the codes after it are left.
    assert auth.sign_in("kim", PASSWORD, join.join(signed.recovery_codes[1:4]))
    with pytest.raises(SignInError, match=WRONG):
        auth.sign_in("kim", PASSWORD, join.join(signed.recovery_codes[:4]))
    assert credentials.recovery_codes_left(credential) == 6
    assert attempts(database)[-1] == ("kim", "wrong", "recovery code")


def test_too_many_codes_pasted_together_are_not_recovery_codes(auth, kim, credentials):
    signed, _ = kim
    credential = credentials.current(signed.user.id).id
    for pasted in (
        "\n".join(signed.recovery_codes + signed.recovery_codes[:1]),
        "".join(signed.recovery_codes) + "K7QPM",
    ):
        with pytest.raises(SignInError, match=WRONG):
            auth.sign_in("kim", PASSWORD, pasted)
    assert credentials.recovery_codes_left(credential) == 10


def test_failures_lock_a_login_name_for_a_while(auth, kim, database):
    _, app = kim
    for _ in range(5):
        with pytest.raises(SignInError, match=WRONG):
            auth.sign_in("kim", "wrong password!", app.next())
    with pytest.raises(SignInError, match="15 minutes") as locked:
        auth.sign_in("kim", PASSWORD, app.next())
    assert locked.value.outcome is LoginOutcome.LOCKED
    # The same for a login nobody has, which tells nothing about who exists.
    for _ in range(5):
        with pytest.raises(SignInError, match=WRONG):
            auth.sign_in("nobody", PASSWORD, app.next())
    with pytest.raises(SignInError, match="15 minutes"):
        auth.sign_in("nobody", PASSWORD, app.next())
    assert attempts(database)[5] == ("kim", "locked", "")


def test_getting_in_starts_the_count_again(auth, kim):
    _, app = kim
    for _ in range(4):
        with pytest.raises(SignInError):
            auth.sign_in("kim", "wrong password!", app.next())
    auth.sign_in("kim", PASSWORD, app.next())
    for _ in range(4):
        with pytest.raises(SignInError, match=WRONG):
            auth.sign_in("kim", "wrong password!", app.next())


def test_a_disabled_user_is_told_only_after_everything_was_right(auth, kim, users, admin):
    signed, app = kim
    users.disable(signed.user.id, actor=admin.id)
    with pytest.raises(SignInError, match=WRONG):
        auth.sign_in("kim", "wrong password!", app.next())
    with pytest.raises(SignInError, match="disabled"):
        auth.sign_in("kim", PASSWORD, app.next())


def test_a_setup_code_sets_a_new_password_and_app(auth, kim, users, sessions, admin):
    """The old password, app and recovery codes stop working, and the user is signed out."""
    signed, old = kim
    token = auth.sign_in("kim", PASSWORD, old.next())
    code = auth.setup_code(signed.user.id, actor=admin.id)
    new = App(auth, "kim")
    codes = auth.set_up("kim", code, NEW_PASSWORD, new.enrollment.token, new.now())

    with pytest.raises(UserError, match="Not signed in"):
        sessions.user(token)
    for password, one_time in [
        (PASSWORD, new.next()),
        (NEW_PASSWORD, old.totp.code(old.totp.step() + 1)),
        (NEW_PASSWORD, signed.recovery_codes[0]),
    ]:
        with pytest.raises(SignInError, match=WRONG):
            auth.sign_in("kim", password, one_time)
    assert sessions.user(auth.sign_in("kim", NEW_PASSWORD, codes[0])).login == "kim"
    assert users.get(signed.user.id).status is UserStatus.APPROVED
    # Used once.
    again = App(auth, "kim")
    with pytest.raises(SignInError, match=WRONG):
        auth.set_up("kim", code, PASSWORD, again.enrollment.token, again.now())


def test_only_the_latest_setup_code_works_and_only_for_a_day(auth, kim, credentials, admin):
    signed, _ = kim
    first = auth.setup_code(signed.user.id, actor=admin.id)
    latest = auth.setup_code(signed.user.id, actor=None)
    assert credentials.setup_code(signed.user.id, first) is None
    assert credentials.setup_code(signed.user.id, latest) is not None
    credentials.add_setup_code(signed.user.id, "OLD-CODE", None, timedelta(seconds=-1))
    assert credentials.setup_code(signed.user.id, "OLD-CODE") is None
    assert credentials.setup_code(signed.user.id, latest) is None


def test_only_an_administrator_or_the_command_line_makes_setup_codes(auth, kim, users, admin):
    signed, _ = kim
    lee = users.sign_up("lee")
    with pytest.raises(UserError, match="administrator"):
        auth.setup_code(lee.id, actor=signed.user.id)
    auth.setup_code(lee.id, actor=admin.id)
    auth.setup_code(lee.id, actor=None)
    assert [(e.action.value, e.actor_id) for e in users.events(lee.id)] == [
        ("sign up", None),
        ("setup code", admin.id),
        ("setup code", None),
    ]


def test_the_first_administrator_sets_up_with_the_command_lines_code(auth, admin, sessions):
    app = App(auth, "admin")
    code = auth.setup_code(admin.id, actor=None)
    codes = auth.set_up(
        "admin", code.lower().replace("-", ""), PASSWORD, app.enrollment.token, app.now()
    )
    assert len(codes) == 10
    assert sessions.user(auth.sign_in("admin", PASSWORD, app.next())).login == "admin"


@pytest.mark.parametrize("login", ["kim", "nobody"])
def test_wrong_setup_codes_are_recorded_and_lock_nothing(auth, kim, database, login):
    """They are too long to guess. The same goes for a login nobody has, so nothing tells."""
    new = App(auth, login)
    wrong = ("ABCD-EFGH-JKMN-PQRS", NEW_PASSWORD, new.enrollment.token, new.now())
    for _ in range(6):
        with pytest.raises(SignInError, match=WRONG):
            auth.set_up(login, *wrong)
    assert {outcome for _, outcome, _ in attempts(database)} == {"wrong"}
    with pytest.raises(SignInError, match=WRONG):
        auth.sign_in(login, "wrong password!", new.next())


def lock(auth, login="kim"):
    for _ in range(5):
        with pytest.raises(SignInError, match=WRONG):
            auth.sign_in(login, "wrong password!", "000000")
    with pytest.raises(SignInError, match="15 minutes"):
        auth.sign_in(login, "wrong password!", "000000")


def test_others_cannot_lock_a_user_out_of_a_browser_they_got_in_from(auth, kim, sessions):
    signed, app = kim
    browser = auth.remember_browser("kim")
    lock(auth)
    with pytest.raises(SignInError, match="15 minutes"):
        auth.sign_in("kim", PASSWORD, app.next())
    assert sessions.user(auth.sign_in("kim", PASSWORD, app.next(), browser)).login == "kim"
    # Getting in there does not give the others five more tries.
    with pytest.raises(SignInError, match="15 minutes"):
        auth.sign_in("kim", PASSWORD, signed.recovery_codes[0])


def test_a_known_browser_still_needs_everything_and_locks_after_its_own_failures(auth, kim):
    _, app = kim
    browser = auth.remember_browser("kim")
    for _ in range(5):
        with pytest.raises(SignInError, match=WRONG):
            auth.sign_in("kim", "wrong password!", app.next(), browser)
    with pytest.raises(SignInError, match="15 minutes"):
        auth.sign_in("kim", PASSWORD, app.next(), browser)
    # Others are counted apart.
    assert auth.sign_in("kim", PASSWORD, app.next())


def test_a_browser_is_known_for_its_own_user_for_ninety_days(auth, kim, credentials, database):
    signed, app = kim
    sign_up(auth, "lee")
    expired = BrowserStore(database, lifetime=timedelta(seconds=-1))
    tokens = [
        auth.remember_browser("lee"),
        expired.remember(credentials.current(signed.user.id).id),
        "made up",
        "\ud800",
        "",
    ]
    lock(auth)
    for token in tokens:
        with pytest.raises(SignInError, match="15 minutes"):
            auth.sign_in("kim", PASSWORD, app.next(), token)
    assert auth.browsers.lifetime == timedelta(days=90)


def test_a_setup_code_is_the_way_back_in_while_others_keep_the_login_locked(auth, kim, admin):
    signed, _ = kim
    known = auth.remember_browser("kim")
    lock(auth)
    code = auth.setup_code(signed.user.id, actor=admin.id)
    new = App(auth, "kim")
    auth.set_up("kim", code, NEW_PASSWORD, new.enrollment.token, new.now())
    lock(auth)
    assert auth.sign_in("kim", NEW_PASSWORD, new.next(), auth.remember_browser("kim"))
    # The browsers known before are forgotten with the old password and app.
    with pytest.raises(SignInError, match="15 minutes"):
        auth.sign_in("kim", NEW_PASSWORD, new.next(), known)


def test_attempts_sent_at_once_do_not_pass_the_limit(auth, kim, database):
    def attempt(_):
        try:
            auth.sign_in("kim", "wrong password!", "000000")
        except SignInError as error:
            return error.outcome

    # Long enough a check for all of them to be running before the first one is recorded.
    auth.hasher = PasswordHasher(time_cost=8, memory_cost=16 * 1024)
    with ThreadPoolExecutor(16) as pool:
        outcomes = list(pool.map(attempt, range(16)))
    assert 1 <= outcomes.count(LoginOutcome.WRONG) <= 5
    assert outcomes.count(LoginOutcome.LOCKED) == 16 - outcomes.count(LoginOutcome.WRONG)
    assert [outcome for _, outcome, _ in attempts(database)].count("wrong") <= 5
    assert not auth._running, "nothing is left counted once they are done"


@pytest.mark.parametrize(
    "code",
    [
        "\u0661\u0662\u0663\u0664\u0665\u0666",
        "\uff11\uff12\uff13\uff14\uff15\uff16",
        "\u00b2" * 6,
        "\ud800" * 10,
        "\x00" * 6,
        "",
    ],
)
def test_a_code_of_odd_characters_is_wrong_like_any_other(auth, kim, database, code):
    """An error of another kind after the right password would tell that it was right."""
    for password in ("wrong password!", PASSWORD):
        with pytest.raises(SignInError, match=WRONG):
            auth.sign_in("kim", password, code)
    assert [outcome for _, outcome, _ in attempts(database)] == ["wrong", "wrong"]
    auth.setup_code(kim[0].user.id, actor=None)
    new = App(auth, "kim")
    with pytest.raises(SignInError, match=WRONG):
        auth.set_up("kim", code, NEW_PASSWORD, new.enrollment.token, new.now())


def test_the_database_alone_holds_no_secret(auth, kim, database):
    signed, app = kim
    with database.transaction() as connection:
        password_hash, sealed = connection.execute(
            "SELECT password_hash, otp_secret FROM user_credentials"
        ).fetchone()
        codes = [
            bytes(h) for (h,) in connection.execute("SELECT code_hash FROM user_recovery_codes")
        ]
    assert password_hash.startswith("$argon2id$")
    assert app.totp.secret not in bytes(sealed)
    assert app.enrollment.secret.encode() not in bytes(sealed)
    assert all(code.encode() not in b"".join(codes) for code in signed.recovery_codes)


@pytest.mark.parametrize(
    ("table", "column"),
    [
        ("user_credentials", "password_hash"),
        ("user_recovery_codes", "code_hash"),
        ("user_setup_codes", "expires_at"),
        ("login_attempts", "outcome"),
        ("user_browsers", "expires_at"),
    ],
)
def test_the_app_role_only_reads_and_adds(auth, kim, database, table, column):
    for statement in (f"UPDATE {table} SET {column} = {column}", f"DELETE FROM {table}"):
        with (
            pytest.raises(psycopg.errors.InsufficientPrivilege),
            database.transaction() as connection,
        ):
            connection.execute(statement)
