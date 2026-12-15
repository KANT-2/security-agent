import pytest


@pytest.mark.skip(reason="SRV-02: to do")
def test_server_with_another_host_key_is_not_logged_in_to():
    """The session stops before authentication and reports HOST_KEY_MISMATCH."""
    raise NotImplementedError


@pytest.mark.skip(reason="SRV-02: to do")
def test_password_only_server_fails():
    """No password is ever tried, and the reason is reported."""
    raise NotImplementedError


@pytest.mark.skip(reason="SEC-03: to do")
def test_only_the_registered_key_is_used():
    """ssh-agent and the default keys of the account are ignored."""
    raise NotImplementedError


@pytest.mark.parametrize("reason", ["connection failed", "timed out", "host key mismatch"])
@pytest.mark.skip(reason="CHK-04: to do")
def test_failure_is_reported_as_unknown(reason):
    """Each failure raises UnknownError with its own reason."""
    raise NotImplementedError


@pytest.mark.skip(reason="SEC-03: to do")
def test_unresponsive_server_ends_within_the_time_limit():
    """A command that never finishes is stopped."""
    raise NotImplementedError


@pytest.mark.skip(reason="SEC-01: to do")
def test_scan_leaves_the_server_unchanged():
    """File contents and modes on the test server are the same before and after."""
    raise NotImplementedError


@pytest.mark.skip(reason="SRV-03: to do")
def test_restricted_key_still_collects():
    """With only the documented account and `restrict` key on the test server, collection works."""
    raise NotImplementedError


@pytest.mark.skip(reason="SRV-03: to do")
def test_restricted_key_cannot_forward_or_get_a_terminal():
    """Port forwarding and pty allocation are refused by the test server."""
    raise NotImplementedError
