import pytest


@pytest.mark.skip(reason="VUL-01: to do")
def test_changes_give_the_same_result_as_a_full_download():
    """Compare both stores at the same point in time."""
    raise NotImplementedError


@pytest.mark.skip(reason="VUL-01: to do")
def test_withdrawn_records_disappear():
    """A record withdrawn in a change is no longer found."""
    raise NotImplementedError


@pytest.mark.skip(reason="VUL-01: to do")
def test_interrupted_download_keeps_the_earlier_data():
    """The update raises AdvisoryError and the store is unchanged."""
    raise NotImplementedError
