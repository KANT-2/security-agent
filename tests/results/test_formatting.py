import pytest


@pytest.mark.skip(reason="VUL-05: to do")
def test_malicious_packages_come_first():
    """Before all vulnerabilities."""
    raise NotImplementedError


@pytest.mark.skip(reason="CHK-04: to do")
def test_unknowns_are_listed_with_their_reasons():
    """Including the unknowns of check results."""
    raise NotImplementedError
