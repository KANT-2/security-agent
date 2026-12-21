import asyncio
from unittest.mock import create_autospec

import pytest

from agent.access import CommandResult, OperatingSystem, SshSession
from agent.results import UnknownError, UnknownReason


def _detect(exit_code, stdout):
    session = create_autospec(SshSession, instance=True)
    session.run.return_value = CommandResult(exit_code, stdout, "")
    return asyncio.run(OperatingSystem.detect(session))


@pytest.mark.parametrize(
    ("release", "expected"),
    [
        (
            'PRETTY_NAME="Ubuntu 24.04.1 LTS"\nNAME="Ubuntu"\nVERSION_ID="24.04"\nID=ubuntu\n',
            OperatingSystem("ubuntu", "24.04", "Ubuntu 24.04.1 LTS", "6.8.0-45-generic"),
        ),
        (
            'NAME="Rocky Linux"\nVERSION_ID="9.4"\nID="rocky"\nPRETTY_NAME="Rocky Linux 9.4 (Blue Onyx)"\n',
            OperatingSystem("rocky", "9.4", "Rocky Linux 9.4 (Blue Onyx)", "6.8.0-45-generic"),
        ),
        (
            'NAME="Alpine Linux"\nID=alpine\nVERSION_ID=3.20.3\n',
            OperatingSystem("alpine", "3.20.3", "Alpine Linux 3.20.3", "6.8.0-45-generic"),
        ),
        (
            # A rolling release has no VERSION_ID.
            "# comment\nNAME='Debian GNU/Linux'\nID=Debian\nPRETTY_NAME='Debian GNU/Linux trixie/sid'\n",
            OperatingSystem("debian", "", "Debian GNU/Linux trixie/sid", "6.8.0-45-generic"),
        ),
    ],
)
def test_distribution_release_and_kernel_are_read(release, expected):
    assert _detect(0, "6.8.0-45-generic\n" + release) == expected


@pytest.mark.parametrize(
    ("exit_code", "stdout"),
    [(1, "6.8.0\n"), (0, "6.8.0\nNAME=Linux\n"), (0, ""), (0, "\nID=debian\n")],
)
def test_unidentified_system_is_unknown(exit_code, stdout):
    """CHK-04: a system that cannot be identified is never guessed."""
    with pytest.raises(UnknownError) as raised:
        _detect(exit_code, stdout)
    assert raised.value.unknown.reason is UnknownReason.COLLECTION_FAILED


@pytest.mark.parametrize(
    "release",
    [
        "ID=debian\nVERSION_ID=" + "1" * 5000,
        'ID="de bian"\nVERSION_ID=12',
        "ID=debian\nVERSION_ID=1\x002",
    ],
)
def test_a_malformed_id_is_no_distribution(release):
    """SEC-06: os-release(5) allows few characters, and the version is read as a number."""
    with pytest.raises(UnknownError) as raised:
        _detect(0, f"6.1.0\n{release}\n")
    assert raised.value.unknown.detail == "os-release holds a malformed ID"


def test_the_name_and_kernel_shown_are_one_line():
    system = _detect(0, 'x\x1b[2J\nID=debian\nVERSION_ID=12\nPRETTY_NAME="' + "D\x07" * 500 + '"\n')
    assert system.running_kernel == "x\ufffd[2J"
    assert system.label.isprintable() and len(system.label) == 200
