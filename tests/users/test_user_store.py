import psycopg
import pytest

from agent.users import Role, UserAction, UserError, UserStatus


def test_signed_up_user_waits_for_approval(users):
    user = users.sign_up("kim")
    assert (user.login, user.role, user.status) == ("kim", Role.USER, UserStatus.PENDING)
    assert users.pending() == [user]
    assert [e.action for e in users.events(user.id)] == [UserAction.SIGN_UP]


@pytest.mark.parametrize("login", ["", "Kim", "kim lee", "-kim", "a" * 65, "kim\n"])
def test_login_has_a_plain_shape(users, login):
    with pytest.raises(UserError, match="A login is"):
        users.sign_up(login)


def test_twenty_people_may_wait_for_approval(users, admin):
    """Anyone may sign up, so the list an administrator reads must not grow without end."""
    waiting = [users.sign_up(f"user-{n}") for n in range(20)]
    with pytest.raises(UserError, match="waiting for approval") as refused:
        users.sign_up("kim")
    assert refused.value.code == "too_many_pending"
    users.approve(waiting[0].id, actor=admin.id)
    users.sign_up("kim")
    with pytest.raises(UserError, match="waiting for approval"):
        users.sign_up("lee")
    # Turning one down makes room too.
    users.disable(waiting[1].id, actor=admin.id)
    users.sign_up("lee")


def test_login_is_taken_once(users):
    users.sign_up("kim")
    with pytest.raises(UserError, match="taken"):
        users.sign_up("kim")


def test_first_administrator_is_approved_by_nobody(users, admin):
    assert admin.is_admin and admin.approved_by is None and admin.approved_at is not None
    [event] = users.events(admin.id)
    assert (event.action, event.actor_id, event.role) == (UserAction.CREATE_ADMIN, None, Role.ADMIN)


def test_only_the_first_administrator_comes_from_the_command_line(users, admin):
    with pytest.raises(UserError, match="An administrator exists"):
        users.create_admin("second")


def test_first_administrator_is_the_earliest_still_approved(users):
    """The web page stands for this administrator until sign-in is decided (WEB-01)."""
    assert users.first_admin() is None
    users.sign_up("kim")
    assert users.first_admin() is None
    first = users.create_admin("admin")
    assert users.first_admin() == first

    lee = users.approve(users.sign_up("lee").id, actor=first.id)
    second = users.set_role(lee.id, Role.ADMIN, actor=first.id)
    assert users.first_admin() == first
    users.disable(first.id, actor=second.id)
    assert users.first_admin() == second


def test_administrator_approves_and_it_is_recorded(users, admin):
    user = users.approve(users.sign_up("kim").id, actor=admin.id)
    assert (user.status, user.approved_by) == (UserStatus.APPROVED, admin.id)
    assert users.pending() == []
    event = users.events(user.id)[-1]
    assert (event.action, event.actor_id) == (UserAction.APPROVE, admin.id)


@pytest.mark.parametrize("approved", [False, True])
def test_only_an_approved_administrator_approves(users, admin, approved):
    actor = users.sign_up("lee")
    if approved:
        users.approve(actor.id, actor=admin.id)
    pending = users.sign_up("kim")
    with pytest.raises(UserError, match="Only an approved administrator"):
        users.approve(pending.id, actor=actor.id)
    assert users.get(pending.id).status is UserStatus.PENDING


def test_disabled_administrator_can_no_longer_approve(users, admin):
    second = users.approve(users.sign_up("lee").id, actor=admin.id)
    users.set_role(second.id, Role.ADMIN, actor=admin.id)
    users.disable(second.id, actor=admin.id)
    with pytest.raises(UserError, match="Only an approved administrator"):
        users.approve(users.sign_up("kim").id, actor=second.id)


def test_disabled_user_can_be_approved_again(users, admin):
    user = users.approve(users.sign_up("kim").id, actor=admin.id)
    users.disable(user.id, actor=admin.id)
    assert users.approve(user.id, actor=admin.id).status is UserStatus.APPROVED
    actions = [e.action for e in users.events(user.id)]
    assert actions == [
        UserAction.SIGN_UP,
        UserAction.APPROVE,
        UserAction.DISABLE,
        UserAction.APPROVE,
    ]


def test_the_last_administrator_cannot_be_removed(users, admin):
    with pytest.raises(UserError, match="no administrator"):
        users.disable(admin.id, actor=admin.id)
    with pytest.raises(UserError, match="no administrator"):
        users.set_role(admin.id, Role.USER, actor=admin.id)
    assert users.get(admin.id).is_admin


def test_an_administrator_can_be_removed_while_another_remains(users, admin):
    second = users.approve(users.sign_up("lee").id, actor=admin.id)
    users.set_role(second.id, Role.ADMIN, actor=admin.id)
    assert users.set_role(admin.id, Role.USER, actor=second.id).role is Role.USER
    event = users.events(admin.id)[-1]
    assert (event.action, event.actor_id, event.role) == (UserAction.ROLE, second.id, Role.USER)


def test_unknown_users_are_reported(users, admin):
    for call in (lambda: users.get(999), lambda: users.find("nobody")):
        with pytest.raises(UserError, match="There is no user"):
            call()
    with pytest.raises(UserError, match="There is no user"):
        users.approve(999, actor=admin.id)


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE user_events SET actor_id = NULL",
        "DELETE FROM user_events",
        "DELETE FROM users",
    ],
)
def test_history_and_users_cannot_be_erased_by_the_agent(database, users, admin, statement):
    users.sign_up("kim")
    with pytest.raises(psycopg.errors.InsufficientPrivilege), database.transaction() as connection:
        connection.execute(statement)
