import pytest

from agent.users import PreferenceStore, SessionStore, UserStore


@pytest.fixture(autouse=True)
def _clean(empty_database):
    pass


@pytest.fixture
def users(database):
    return UserStore(database)


@pytest.fixture
def sessions(database):
    return SessionStore(database)


@pytest.fixture
def preferences(database):
    return PreferenceStore(database)


@pytest.fixture
def admin(users):
    return users.create_admin("admin")
