import pytest


@pytest.mark.skip(reason="CHK-02: to do")
def test_open_and_closed_ports_differ():
    """An open port also returns the product and version of its banner."""
    raise NotImplementedError


@pytest.mark.skip(reason="SEC-04: to do")
def test_raw_banner_is_dropped():
    """Text in the banner beyond product and version is kept nowhere."""
    raise NotImplementedError
