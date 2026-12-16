import pytest

from agent.checks import Activation, ActivationState, CheckError


def test_activation_says_where_it_applies():
    assert str(Activation()) == "draft"
    assert str(Activation(ActivationState.ACTIVE, ("web1", "db1"))) == "active on web1, db1"
    assert str(Activation(ActivationState.ACTIVE)) == "active on no server"
    assert str(Activation(ActivationState.DISMISSED)) == "dismissed"


@pytest.mark.parametrize("state", [ActivationState.DRAFT, ActivationState.DISMISSED])
def test_servers_are_listed_only_when_active(state):
    with pytest.raises(CheckError):
        Activation(state, ("web1",))
