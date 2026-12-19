import pytest


@pytest.mark.parametrize("path", ["/etc/../root/.bashrc", "/allowed/link-to-outside"])
@pytest.mark.skip(reason="SRV-05: to do")
def test_paths_outside_the_allow_list_are_refused(path):
    """The real path is compared, after following symbolic links."""
    raise NotImplementedError


@pytest.mark.skip(reason="SRV-05: to do")
def test_contents_of_secret_files_are_refused():
    """Even when the file is on the allow list."""
    raise NotImplementedError


@pytest.mark.skip(reason="SRV-05: to do")
def test_the_journal_gives_only_sshd_records():
    """The helper reads sshd's authentication records from the journal, and no other service's."""
    raise NotImplementedError
