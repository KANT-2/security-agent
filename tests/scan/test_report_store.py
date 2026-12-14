import pytest


@pytest.mark.skip(reason="VUL-06: to do")
def test_known_results_are_not_new_again():
    """The same report has nothing new the second time."""
    raise NotImplementedError


@pytest.mark.skip(reason="VUL-06: to do")
def test_resolved_results_are_forgotten():
    """A vulnerability that is gone counts as new if it returns."""
    raise NotImplementedError


@pytest.mark.skip(reason="VUL-06: to do")
def test_results_that_could_not_be_checked_are_kept():
    """A failed scan does not count as resolved."""
    raise NotImplementedError
