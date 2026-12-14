import pytest


@pytest.mark.skip(reason="VUL-03: to do")
def test_versions_in_every_virtual_environment_are_found():
    """Two environments with different versions give two packages with their locations."""
    raise NotImplementedError


@pytest.mark.skip(reason="VUL-04: to do")
def test_packages_of_the_distribution_are_left_out():
    """For example python3-requests on Debian."""
    raise NotImplementedError


@pytest.mark.skip(reason="VUL-03: to do")
def test_places_not_searched_in_time_are_reported():
    """The packages found so far are returned together with INCOMPLETE unknowns."""
    raise NotImplementedError
