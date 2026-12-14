import pytest


@pytest.mark.skip(reason="VUL-02: to do")
def test_release_without_data_is_unknown():
    """osv_names raises UnknownError with NO_ADVISORY_DATA instead of using a similar release."""
    raise NotImplementedError
