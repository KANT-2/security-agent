"""WEB-02: each user chooses whether scheduled scan results come to their main conversation."""

import psycopg
import pytest

from agent.assistant import ResultDeliveryStore
from agent.users import PreferenceStore, UserError, UserStore


@pytest.fixture
def choices(database, empty_database):
    return ResultDeliveryStore(database)


@pytest.fixture
def users(database, empty_database):
    accounts = UserStore(database)
    return accounts.sign_up("alice").id, accounts.sign_up("bob").id


def test_results_come_until_the_user_stops_them(choices, users):
    alice, bob = users
    assert choices.receives(alice)
    choices.choose(alice, False)
    assert not choices.receives(alice)
    assert choices.receives(bob)
    choices.choose(alice, True)
    assert choices.receives(alice)


def test_every_choice_is_kept_and_none_is_changed(database, choices, users):
    """Turning results off can stop the scheduled scan (OPS-01): who did it and when stays."""
    alice, _ = users
    choices.choose(alice, False)
    choices.choose(alice, True)
    with database.transaction() as connection:
        kept = connection.execute(
            "SELECT user_id, receive FROM result_deliveries ORDER BY id"
        ).fetchall()
    assert kept == [(alice, False), (alice, True)]
    for statement in (
        "UPDATE result_deliveries SET receive = false",
        "DELETE FROM result_deliveries",
    ):
        with (
            pytest.raises(psycopg.errors.InsufficientPrivilege),
            database.transaction() as connection,
        ):
            connection.execute(statement)


def test_the_model_cannot_stop_the_results(database, users):
    """AGT-04: answer settings, which the model may save, have no such key."""
    alice, _ = users
    with pytest.raises(UserError):
        PreferenceStore(database).set(alice, "receive_results", "false")
