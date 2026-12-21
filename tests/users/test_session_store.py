from datetime import timedelta

import pytest

from agent.users import SessionStore, UserError


@pytest.fixture
def kim(users, admin):
    return users.approve(users.sign_up("kim").id, actor=admin.id)


def test_session_tells_who_is_signed_in(sessions, kim):
    token = sessions.start(kim.id)
    assert sessions.user(token).login == "kim"


def test_user_waiting_for_approval_cannot_sign_in(sessions, users):
    with pytest.raises(UserError, match="Only approved users"):
        sessions.start(users.sign_up("lee").id)


@pytest.mark.parametrize("token", ["", "made-up"])
def test_unknown_token_is_not_signed_in(sessions, kim, token):
    sessions.start(kim.id)
    with pytest.raises(UserError, match="Not signed in"):
        sessions.user(token)


def test_ended_session_stops_working(sessions, kim):
    token, other = sessions.start(kim.id), sessions.start(kim.id)
    sessions.end(token)
    with pytest.raises(UserError, match="Not signed in"):
        sessions.user(token)
    assert sessions.user(other) == kim
    sessions.end_all(kim.id)
    with pytest.raises(UserError, match="Not signed in"):
        sessions.user(other)


def test_expired_session_stops_working(database, kim):
    token = SessionStore(database, lifetime=timedelta(seconds=-1)).start(kim.id)
    with pytest.raises(UserError, match="Not signed in"):
        SessionStore(database).user(token)


def test_disabling_a_user_ends_their_sessions_at_once(sessions, users, admin, kim):
    token = sessions.start(kim.id)
    users.disable(kim.id, actor=admin.id)
    with pytest.raises(UserError, match="Not signed in"):
        sessions.user(token)
    # Approving the user again does not bring an old session back.
    users.approve(kim.id, actor=admin.id)
    with pytest.raises(UserError, match="Not signed in"):
        sessions.user(token)
    assert sessions.user(sessions.start(kim.id)).login == "kim"


def test_tokens_are_not_stored(database, sessions, kim):
    token = sessions.start(kim.id)
    with database.transaction() as connection:
        rows = connection.execute("SELECT * FROM user_sessions").fetchall()
    assert token not in repr(rows)
    assert token.encode() not in b"".join(r[2] for r in rows)
