import pytest


@pytest.mark.parametrize("collector", ["dpkg", "rpm", "apk"])
@pytest.mark.skip(reason="CHK-01: to do")
def test_installed_packages_are_listed(collector):
    """Names, versions and source packages match the package manager's own output."""
    raise NotImplementedError


@pytest.mark.parametrize("collector", ["dpkg", "rpm", "apk"])
@pytest.mark.skip(reason="VUL-02: to do")
def test_only_the_running_kernel_is_listed(collector):
    """Other installed kernels are left out."""
    raise NotImplementedError
