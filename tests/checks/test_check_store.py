import pytest


@pytest.mark.skip(reason="AGT-04: to do")
def test_saving_the_same_name_adds_a_version():
    """The earlier version, and its activation, stay as they were."""
    raise NotImplementedError


@pytest.mark.skip(reason="AGT-04: to do")
def test_name_of_another_author_is_refused():
    """The model cannot save a version of a check an administrator wrote."""
    raise NotImplementedError


@pytest.mark.skip(reason="SRV-04: to do")
def test_drafts_and_dismissed_versions_are_never_active():
    """active_for leaves them out on every server."""
    raise NotImplementedError


@pytest.mark.skip(reason="SRV-04: to do")
def test_version_applied_to_one_server_is_active_only_there():
    """Applying to web1 leaves db1 without it."""
    raise NotImplementedError


@pytest.mark.skip(reason="SRV-04: to do")
def test_version_applied_to_all_servers_is_active_everywhere():
    """Every registered server gets it."""
    raise NotImplementedError


@pytest.mark.skip(reason="SRV-04: to do")
def test_new_version_waits_for_its_own_activation():
    """Until it is activated, the earlier active version keeps being used."""
    raise NotImplementedError


@pytest.mark.skip(reason="SRV-04: to do")
def test_unregistered_server_loses_its_activations():
    """forget_server removes activations limited to that server, not the others."""
    raise NotImplementedError
