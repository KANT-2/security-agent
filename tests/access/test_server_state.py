import subprocess
from datetime import UTC, datetime

import pytest

from agent.access import ServerState, commands
from agent.results import UnknownError, UnknownReason

BOOT = "cd31b777-ffa6-49f5-bffc-b3ce51cf0278"


def test_state_is_read_on_the_servers_clock():
    """The latest package database counts: rpm may have two, and an old one stays behind."""
    state = ServerState.parse(
        f"now\t1797656323\nboot\t{BOOT}\npackages\t1797580000\npackages\t1797580880\n"
    )
    assert state == ServerState(
        datetime.fromtimestamp(1797656323, UTC), BOOT, datetime.fromtimestamp(1797580880, UTC)
    )


def test_a_server_without_a_known_package_database_has_no_change_time():
    assert ServerState.parse(f"now\t1797656323\nboot\t{BOOT}\n").packages_changed_at is None


@pytest.mark.parametrize(
    "output",
    [
        f"boot\t{BOOT}\n",
        "now\t1797656323\n",
        f"now\t-5\nboot\t{BOOT}\n",
        f"now\t1797656323\nboot\t{BOOT}\npackages\tsoon\n",
        "now\t1797656323\nboot\t<a href=x>\n",
        f"now\t1\nnow\t2\nboot\t{BOOT}\n",
    ],
)
def test_other_output_is_not_kept(output):
    """Only a number and a UUID can reach the snapshot, and the output is never repeated."""
    with pytest.raises(UnknownError) as raised:
        ServerState.parse(output)
    assert raised.value.unknown.reason is UnknownReason.COLLECTION_FAILED
    assert "href" not in str(raised.value) and raised.value.unknown.detail


def test_the_script_and_the_parser_agree():
    """The command runs here, on Linux like the servers, and its output can be read."""
    command = commands.server_state()
    result = subprocess.run(list(command.arguments), capture_output=True, text=True, check=True)
    state = ServerState.parse(result.stdout)
    assert abs((state.read_at - datetime.now(UTC)).total_seconds()) < 60


@pytest.mark.parametrize("seconds", ["9" * 12, "9" * 20, "²²²", "-1", "1 2"])
def test_a_time_no_clock_tells_is_unknown(seconds):
    """SEC-06: a server chooses the number, and one too large ended the scan of every server."""
    for output in (
        f"now\t{seconds}\nboot\t{BOOT}\n",
        f"now\t1797656323\nboot\t{BOOT}\npackages\t{seconds}\n",
    ):
        with pytest.raises(UnknownError):
            ServerState.parse(output)
