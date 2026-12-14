import pytest


@pytest.mark.skip(reason="SEC-01: to do")
def test_every_command_only_reads():
    """Compare every command in commands.py with a reviewed list."""
    raise NotImplementedError


@pytest.mark.parametrize("value", ["a b", "$(id)", "'; id #", "-rf"])
@pytest.mark.skip(reason="SEC-01: to do")
def test_values_are_never_parsed_as_code(value):
    """Paths and names reach the program as one plain argument."""
    raise NotImplementedError


@pytest.mark.skip(reason="SEC-03: to do")
def test_library_search_has_low_priority():
    """Both library searches run with nice and ionice, and have a time limit."""
    raise NotImplementedError


@pytest.mark.skip(reason="VUL-03: to do")
def test_library_search_starts_no_language_tools():
    """pip, npm, python and node are never started."""
    raise NotImplementedError
