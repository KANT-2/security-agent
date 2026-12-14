import pytest


@pytest.mark.skip(reason="VUL-06: to do")
def test_there_is_no_alert_without_new_results():
    """build_alert returns None."""
    raise NotImplementedError


@pytest.mark.skip(reason="VUL-06: to do")
def test_only_affected_servers_are_mentioned():
    """One new advisory names only the servers that have the package."""
    raise NotImplementedError


@pytest.mark.skip(reason="OPS-01: to do")
def test_unreachable_servers_are_mentioned():
    """The administrator learns that a server could not be scanned."""
    raise NotImplementedError
