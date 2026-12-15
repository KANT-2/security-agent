import pytest


@pytest.mark.skip(reason="CHK-01: to do")
def test_attributes_are_read():
    """Existence, type, owner, group and mode are correct."""
    raise NotImplementedError


@pytest.mark.skip(reason="CHK-06: to do")
def test_only_the_value_of_the_key_leaves_the_probe():
    """A test password elsewhere in the file is in neither the value, the logs nor any error."""
    raise NotImplementedError


@pytest.mark.skip(reason="CHK-06: to do")
def test_secret_file_is_never_read():
    """Only attributes are read; no command that reads contents runs."""
    raise NotImplementedError
