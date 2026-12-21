from datetime import UTC, datetime

import pytest

from agent.access import SshdLogins
from agent.results import UnknownError

OWN = "SHA256:" + "a" * 43
OTHER = "SHA256:" + "b" * 43
AT = datetime.fromtimestamp(1797656323, UTC)


def test_logins_are_read_as_times_and_keys():
    logins = SshdLogins.parse(
        ["since\t1797600000", f"1797656000\t{OWN}", "1797656400\tpassword", ""]
    )
    assert logins.since == datetime.fromtimestamp(1797600000, UTC)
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
    assert SshdLogins.parse(["since\t1797600000", *lines]).by_others_since(AT, OWN) is others


def test_records_that_begin_after_the_snapshot_are_not_enough():
    """CHK-04: a trimmed journal says nothing of the logins it lost."""
    logins = SshdLogins.parse([f"since\t{int(AT.timestamp()) + 1}"])
    with pytest.raises(UnknownError) as raised:
        logins.by_others_since(AT, OWN)
    assert raised.value.unknown.detail == "the records begin after the snapshot"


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
    """awk on the server should leave users and addresses there; if it does not, nothing is
    kept and the snapshot is not trusted."""
    with pytest.raises(UnknownError) as raised:
        SshdLogins.parse(["since\t1797600000", line])
    assert "alice" not in str(raised.value) and "203.0.113.7" not in str(raised.value)


@pytest.mark.parametrize(
    "lines",
    [["since\t" + "9" * 20], ["since\t²²²"], ["since\t1797600000", f"{'9' * 20}\t{OWN}"]],
)
def test_a_time_no_clock_tells_is_unknown(lines):
    """SEC-06: a server chooses the number, and one too large ended the scan of every server."""
    with pytest.raises(UnknownError):
        SshdLogins.parse(lines)
