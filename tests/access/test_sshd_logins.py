from datetime import UTC, datetime

import pytest

from agent.access import SshdLogins
from agent.results import UnknownError

OWN = "SHA256:" + "a" * 43
OTHER = "SHA256:" + "b" * 43
AT = datetime.fromtimestamp(1797656323, UTC)


def test_logins_are_read_as_times_and_keys():
    logins = SshdLogins.parse([f"1797656000\t{OWN}", "1797656400\tpassword", ""])
    assert logins.logins == (
        (datetime.fromtimestamp(1797656000, UTC), OWN),
        (datetime.fromtimestamp(1797656400, UTC), "password"),
    )


@pytest.mark.parametrize(
    ("lines", "others"),
    [
        ([f"1797656400\t{OWN}"], False),
        ([f"1797656000\t{OTHER}"], False),
        ([f"1797656400\t{OTHER}"], True),
        (["1797656323\tpassword"], True),
    ],
)
def test_only_others_since_the_snapshot_count(lines, others):
    """The agent's own key logs in for every scan; it says nothing of the server changing."""
    assert SshdLogins.parse(lines).by_others_since(AT, OWN) is others


@pytest.mark.parametrize(
    "line",
    [
        "1797656400\talice from 203.0.113.7",
        f"-1\t{OWN}",
        "1797656400\tSHA256:short",
        f"Accepted publickey for alice\t{OWN}",
    ],
)
def test_anything_but_a_time_and_a_key_is_refused(line):
    """The helper should leave users and addresses on the server; if it does not, nothing is
    kept and the snapshot is not trusted."""
    with pytest.raises(UnknownError) as raised:
        SshdLogins.parse([line])
    assert "alice" not in str(raised.value) and "203.0.113.7" not in str(raised.value)
