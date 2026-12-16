from pathlib import Path

import psycopg
import pytest

from agent.access import RootDecision, RootGrantStore, RootRequest
from agent.servers import Server, ServerStore
from agent.users import UserStore

REQUEST = RootRequest("web1", "app.password", "/etc/app/config.yml")


@pytest.fixture(autouse=True)
def servers(database, empty_database):
    servers = ServerStore(database)
    servers.add(Server("web1", "10.0.0.5", "scan", Path("/keys/web1"), "ssh-ed25519 AAAA"))
    return servers


@pytest.fixture
def grants(database):
    return RootGrantStore(database)


def _uses(database):
    with database.transaction() as connection:
        return connection.execute(
            "SELECT server, fact, path, scheduled, allowed FROM root_grant_uses ORDER BY id"
        ).fetchall()


def test_undecided_is_not_allowed(database, grants):
    assert grants.use(REQUEST, scheduled=False) is False
    assert _uses(database) == [("web1", "app.password", "/etc/app/config.yml", False, False)]


def test_once_is_spent_after_one_use(grants):
    """The next collection has to ask again."""
    grants.decide(REQUEST, RootDecision.ONCE)
    assert grants.use(REQUEST, scheduled=False) is True
    assert grants.use(REQUEST, scheduled=False) is False
    grants.decide(REQUEST, RootDecision.ONCE)
    assert grants.use(REQUEST, scheduled=False) is True


def test_scheduled_scan_uses_only_permanent_grants(grants):
    """ONCE is neither accepted nor spent by a scheduled collection."""
    grants.decide(REQUEST, RootDecision.ONCE)
    assert grants.use(REQUEST, scheduled=True) is False
    assert grants.use(REQUEST, scheduled=False) is True
    grants.decide(REQUEST, RootDecision.ALWAYS)
    assert grants.use(REQUEST, scheduled=True) is True
    assert grants.use(REQUEST, scheduled=True) is True


def test_latest_decision_wins(grants):
    grants.decide(REQUEST, RootDecision.ALWAYS)
    grants.decide(REQUEST, RootDecision.DENY)
    assert grants.use(REQUEST, scheduled=False) is False


def test_decision_applies_to_its_own_fact_and_path(grants):
    grants.decide(REQUEST, RootDecision.ALWAYS)
    other = RootRequest("web1", "app.password", "/etc/app/other.yml")
    assert grants.use(other, scheduled=False) is False


def test_server_registered_again_starts_without_decisions(grants, servers):
    grants.decide(REQUEST, RootDecision.ALWAYS)
    web1 = servers.get("web1")
    servers.remove("web1")
    servers.add(web1)
    assert grants.use(REQUEST, scheduled=True) is False


def test_decisions_and_uses_are_kept_with_who_decided(database, grants):
    admin = UserStore(database).create_admin("admin")
    grants.decide(REQUEST, RootDecision.ONCE, actor=admin.id)
    grants.use(REQUEST, scheduled=False)
    with database.transaction() as connection:
        decided_by = connection.execute("SELECT decided_by FROM root_grants").fetchall()
        used = connection.execute(
            "SELECT g.decided_by, u.allowed FROM root_grant_uses u JOIN root_grants g"
            " ON g.id = u.grant_id"
        ).fetchall()
    assert decided_by == [(admin.id,)]
    assert used == [(admin.id, True)]


@pytest.mark.parametrize(
    "statement",
    [
        "DELETE FROM root_grant_spent",
        "UPDATE root_grants SET decision = 'always'",
        "DELETE FROM root_grant_uses",
    ],
)
def test_grants_cannot_be_rewritten_by_the_agent(database, grants, statement):
    grants.decide(REQUEST, RootDecision.ONCE)
    grants.use(REQUEST, scheduled=False)
    with pytest.raises(psycopg.errors.InsufficientPrivilege), database.transaction() as connection:
        connection.execute(statement)


def test_decision_says_whether_the_user_has_to_be_asked(grants):
    """SRV-05: with no decision or a spent ONCE, ask. A DENY stays until the user decides again."""
    assert grants.decision(REQUEST) is None
    grants.decide(REQUEST, RootDecision.ONCE)
    assert grants.decision(REQUEST) is RootDecision.ONCE
    grants.use(REQUEST, scheduled=False)
    assert grants.decision(REQUEST) is None
    grants.decide(REQUEST, RootDecision.DENY)
    assert grants.decision(REQUEST) is RootDecision.DENY
    grants.decide(REQUEST, RootDecision.ALWAYS)
    grants.use(REQUEST, scheduled=False)
    assert grants.decision(REQUEST) is RootDecision.ALWAYS
