import pytest


@pytest.mark.skip(reason="SRV-01: to do")
def test_registered_server_is_listed():
    """A registered server appears in the list after reopening the store."""
    raise NotImplementedError


@pytest.mark.skip(reason="SEC-02: to do")
def test_removed_server_can_no_longer_be_used():
    """Getting a removed server raises ServerError."""
    raise NotImplementedError


@pytest.mark.skip(reason="SEC-02: to do")
def test_server_cannot_be_found_by_address():
    """Only registered names are accepted, not their addresses."""
    raise NotImplementedError
