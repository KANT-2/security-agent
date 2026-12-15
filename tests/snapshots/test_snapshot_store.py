import pytest


@pytest.mark.skip(reason="CHK-06: to do")
def test_latest_snapshot_is_the_newest():
    """After reopening the store, latest returns the last snapshot saved for the server."""
    raise NotImplementedError


@pytest.mark.skip(reason="CHK-06: to do")
def test_server_never_collected_has_no_snapshot():
    """latest returns None."""
    raise NotImplementedError


@pytest.mark.skip(reason="CHK-06: to do")
def test_judging_a_stored_snapshot_again_gives_the_same_result():
    """A snapshot read back from the store gives the same report as before it was saved."""
    raise NotImplementedError
