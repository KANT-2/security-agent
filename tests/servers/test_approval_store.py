import pytest


@pytest.mark.parametrize("field", ["address", "user", "host_key"])
@pytest.mark.skip(reason="SRV-04: to do")
def test_changed_server_loses_its_approval(field):
    """Changing any of these fields withdraws the approval."""
    raise NotImplementedError


@pytest.mark.skip(reason="SRV-04: to do")
def test_approval_does_not_affect_other_servers():
    """Approving one server leaves the others unapproved."""
    raise NotImplementedError
