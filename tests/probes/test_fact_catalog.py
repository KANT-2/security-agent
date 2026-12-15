import pytest


@pytest.mark.skip(reason="CHK-06: to do")
def test_proposal_is_not_collected_until_accepted():
    """all() leaves proposals out; accept() moves one in."""
    raise NotImplementedError


@pytest.mark.parametrize("case", ["unknown probe", "text without reason", "choice without choices"])
@pytest.mark.skip(reason="CHK-06: to do")
def test_invalid_entry_is_refused(case):
    """add() and propose() raise FactError."""
    raise NotImplementedError


@pytest.mark.skip(reason="CHK-06: to do")
def test_contents_of_secret_files_cannot_be_read():
    """An entry with a parser on a secret file is refused."""
    raise NotImplementedError
