import pytest


@pytest.mark.skip(reason="CHK-04: to do")
def test_incomplete_scan_without_findings_is_unknown():
    """Any unknown without a vulnerability gives UNKNOWN, never OK."""
    raise NotImplementedError
