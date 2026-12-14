import pytest


@pytest.mark.skip(reason="SRV-01: to do")
def test_key_readable_by_others_is_rejected():
    """Any permission for group or others raises ServerError."""
    raise NotImplementedError
