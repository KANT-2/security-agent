import pytest


@pytest.mark.skip(reason="SEC-05: to do")
def test_traces_contain_no_contents():
    """With tracing on, neither messages nor errors contain addresses or file contents."""
    raise NotImplementedError
