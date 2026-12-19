import os
import subprocess
from datetime import UTC, datetime, timedelta

import pytest

from agent.access import LoginHistory, commands
from agent.results import UnknownError

AT = datetime(2026, 12, 19, 3, 0, tzinfo=UTC)

LAST = """\
alice    pts/0        203.0.113.7      2026-12-19T10:00:00+09:00 - 2026-12-19T11:00:00+09:00  (01:00)
bob      pts/1        198.51.100.2     2026-12-19T12:00:00+09:00   still logged in
reboot   system boot  6.1.0-21-amd64   2026-12-19T09:00:00+09:00   still running
carol    tty1                          2026-12-18T09:00:00+09:00 - crash
dave     pts/2        host.example     2026-12-17T09:00:00+09:00   gone - no logout

wtmp begins 2026-10-02T08:14:40+00:00
"""


def sessions(*pairs):
    return LoginHistory(tuple(pairs))


@pytest.mark.parametrize(
    ("history", "active"),
    [
        (sessions(), False),
        (sessions((AT - timedelta(hours=2), AT - timedelta(hours=1))), False),
        (sessions((AT + timedelta(minutes=1), AT + timedelta(minutes=2))), True),
        # Logged in before the snapshot and out after it: they could change things in between.
        (sessions((AT - timedelta(hours=1), AT + timedelta(minutes=1))), True),
        (sessions((AT - timedelta(days=3), None)), True),
    ],
)
def test_a_session_open_at_or_after_the_snapshot_counts(history, active):
    assert history.active_since(AT) is active


def test_records_are_read_as_times_only():
    history = LoginHistory.parse(
        [
            "2026-12-19T10:00:00+09:00\t2026-12-19T11:00:00+09:00",
            "2026-12-19T12:00:00+09:00\topen",
            "2026-12-18T09:00:00+09:00\t-",
            "",
        ]
    )
    began = datetime.fromisoformat("2026-12-18T09:00:00+09:00")
    assert history.sessions[1] == (datetime.fromisoformat("2026-12-19T12:00:00+09:00"), None)
    # An end that was not recorded is taken as the start: a boot ID tells a crash.
    assert history.sessions[2] == (began, began)


@pytest.mark.parametrize("line", ["alice\tpts/0", "2026-12-19T10:00:00\topen", "x\t-"])
def test_other_lines_are_refused_without_repeating_them(line):
    """A time without an offset could be in any time zone."""
    with pytest.raises(UnknownError) as raised:
        LoginHistory.parse([line])
    assert "alice" not in str(raised.value)


@pytest.fixture
def path(tmp_path):
    """A PATH where `last` or `wtmpdb` print LAST, to run the script here."""

    def make(*programs):
        for program in programs:
            fake = tmp_path / program
            fake.write_text(f"#!/bin/sh\ncat <<'OUT'\n{LAST}OUT\n")
            fake.chmod(0o755)
        return f"{tmp_path}:/usr/bin:/bin"

    return make


@pytest.mark.parametrize("program", ["last", "wtmpdb"])
def test_only_times_leave_the_server(path, program):
    """CHK-06: no user name or address is printed, and boots are left out."""
    environment = dict(os.environ, PATH=path(program))
    result = subprocess.run(
        list(commands.login_sessions().arguments),
        capture_output=True,
        text=True,
        env=environment,
        check=True,
    )
    for name in ("alice", "bob", "203.0.113.7", "host.example", "reboot", "pts/"):
        assert name not in result.stdout
    history = LoginHistory.parse(result.stdout.splitlines())
    assert len(history.sessions) == 4
    assert history.active_since(datetime(2026, 12, 19, 4, 0, tzinfo=UTC))


def test_without_a_program_for_the_records_it_fails(tmp_path):
    """So the snapshot is not trusted, rather than found unchanged (CHK-04)."""
    environment = dict(os.environ, PATH=str(tmp_path))
    result = subprocess.run(
        ["/bin/sh", *commands.login_sessions().arguments[1:]],
        capture_output=True,
        text=True,
        env=environment,
        check=False,
    )
    assert result.returncode != 0
