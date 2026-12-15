import pytest

from agent.checks import Activation, ActivationState, CheckError


def test_activation_says_where_it_applies():
    assert str(Activation()) == "draft"
    assert str(Activation(ActivationState.ALL_SERVERS)) == "active on all servers"
    assert str(Activation(ActivationState.SOME_SERVERS, ("web1", "db1"))) == "active on web1, db1"


@pytest.mark.parametrize(
    ("state", "servers"),
    [
        (ActivationState.SOME_SERVERS, ()),
        (ActivationState.ALL_SERVERS, ("web1",)),
        (ActivationState.DRAFT, ("web1",)),
    ],
)
def test_servers_are_listed_only_for_some_servers(state, servers):
    with pytest.raises(CheckError):
        Activation(state, servers)
