import pytest


@pytest.mark.skip(reason="CHK-01: to do")
def test_attributes_are_read():
    """Existence, type, owner, group and mode are correct."""
    raise NotImplementedError


@pytest.mark.skip(reason="SEC-04: to do")
def test_content_is_private():
    """A test password in the file is in neither the values nor the repr."""
    raise NotImplementedError
