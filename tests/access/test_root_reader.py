import pytest


@pytest.mark.parametrize("case", ["denied", "not decided", "helper not installed"])
@pytest.mark.skip(reason="SRV-05: to do")
def test_missing_permission_is_reported_as_root_required(case):
    """Nothing is read in any of these cases."""
    raise NotImplementedError
