import pytest


@pytest.mark.skip(reason="SRV-05: to do")
def test_once_is_spent_after_one_use():
    """The next collection has to ask again."""
    raise NotImplementedError


@pytest.mark.skip(reason="SRV-05: to do")
def test_scheduled_scan_uses_only_permanent_grants():
    """ONCE is neither accepted nor spent by a scheduled collection."""
    raise NotImplementedError
