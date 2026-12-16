from dataclasses import replace

import psycopg
import pytest

from agent.servers import ServerError, ServerStore
from agent.users import UserStore


def test_registered_server_is_listed(database, servers, web1):
    """A registered server appears in the list after reopening the store."""
    servers.add(web1)
    assert ServerStore(database).all() == [web1]
    assert ServerStore(database).get("web1") == web1


def test_name_is_registered_once(servers, web1):
    servers.add(web1)
    with pytest.raises(ServerError, match="already registered"):
        servers.add(web1)


@pytest.mark.parametrize(("name", "port"), [("web 1", 22), ("-web1", 22), ("web1", 0)])
def test_name_and_port_have_a_plain_shape(servers, web1, name, port):

    with pytest.raises(ServerError, match="A server name is"):
        servers.add(replace(web1, name=name, port=port))


def test_a_name_is_never_an_address(servers, web1):
    """No name is the address of a registered server, in any case, its own included (SEC-04)."""
    servers.add(replace(web1, name="db1", address="App.Internal"))
    servers.add(replace(web1, name="cache.internal", address="10.0.0.7"))
    overlapping = [
        replace(web1, name="10.0.0.5"),  # its own address
        replace(web1, name="app.internal"),  # the address of db1
        replace(web1, address="CACHE.internal"),  # the name of a registered server
    ]
    for server in overlapping:
        with pytest.raises(ServerError, match="cannot be the address") as error:
            servers.add(server)
        assert "10.0.0" not in str(error.value) and "internal" not in str(error.value)
    assert [server.name for server in servers.all()] == ["cache.internal", "db1"]


def test_removed_server_can_no_longer_be_used(servers, web1):
    """Getting a removed server raises ServerError."""
    servers.add(web1)
    servers.remove("web1")
    with pytest.raises(ServerError, match="No server is registered"):
        servers.get("web1")
    with pytest.raises(ServerError, match="No server is registered"):
        servers.remove("web1")
    assert servers.all() == []


def test_server_cannot_be_found_by_address(servers, web1):
    """Only registered names are accepted, not their addresses."""
    servers.add(web1)
    with pytest.raises(ServerError) as error:
        servers.get("10.0.0.5")
    # The address the user typed is not repeated, so it does not reach the model (SEC-04).
    assert "10.0.0.5" not in str(error.value)


def test_who_registered_and_removed_is_kept(database, servers, web1):
    admin = UserStore(database).create_admin("admin")
    servers.add(web1, actor=admin.id)
    servers.remove("web1", actor=admin.id)
    servers.add(web1)
    with database.transaction() as connection:
        events = connection.execute(
            "SELECT server, action, actor_id FROM server_events ORDER BY id"
        ).fetchall()
        registered_by = connection.execute("SELECT registered_by FROM servers").fetchone()
    assert events == [
        ("web1", "register", admin.id),
        ("web1", "remove", admin.id),
        ("web1", "register", None),
    ]
    assert registered_by == (None,)


def test_only_the_key_path_is_stored(database, servers, web1):
    servers.add(web1)
    with database.transaction() as connection:
        columns = [
            name
            for (name,) in connection.execute(
                "SELECT column_name FROM information_schema.columns WHERE table_name = 'servers'"
            )
        ]
    assert "key_path" in columns
    assert not {"key", "private_key", "password"} & set(columns)


def test_history_of_servers_cannot_be_erased_by_the_agent(database, servers, web1):
    servers.add(web1)
    with pytest.raises(psycopg.errors.InsufficientPrivilege), database.transaction() as connection:
        connection.execute("DELETE FROM server_events")
