"""CHK-01: the settings of BIND, read by the real command from a stand-in for named-checkconf.

The stand-in prints what named-checkconf of BIND 9.20.30 printed for such settings (2026-12-22)."""

import asyncio
import shutil
import subprocess
from unittest.mock import create_autospec

import pytest

from agent.access import CommandResult, RootReader, SshSession, Target, commands
from agent.probes import FactSpec, FactType
from agent.probes.bind_probe import BindProbe
from agent.probes.bind_settings import BindSettings
from agent.results import UnknownError, UnknownReason
from agent.servers import Server

SERVER = Server("dns1", "dns1.internal", "scan", "/keys/scan", "ssh-ed25519 AAAA")
PASSWORD = "not-a-real-password"
FACT = FactSpec("named.dnssec_validation", "bind", "", FactType.BOOLEAN, "dnssec_validation")
CHECKCONF = """#!/bin/sh
folder=$(dirname "$0")
[ "$*" = "-px $SETTINGS" ] || exit 9
cat "$folder/told" >&2
cat "$folder/printed"
exit $CODE
"""
# A view in front of the offices looks names up; the one for everyone else does not.
PRINTED = f"""logging {{
\tchannel "c" {{
\t\tfile "{PASSWORD}";
\t}};
}};
options {{
\tdirectory "/var/cache/bind";
\tversion "recursion yes;";
\tdnssec-validation auto;
\trecursion no;
}};
view "offices" {{
\tmatch-clients {{
\t\t10.0.0.0/8;
\t}};
\tzone "payroll.internal" {{
\t\ttype primary;
\t\tfile "/etc/bind/db.payroll";
\t}};
\trecursion yes;
}};
view "public" {{
}};
key "transfer" {{
\talgorithm "hmac-sha256";
\tsecret "????????????????????????";
}};
"""


class FakeServer:
    """Runs the command on this computer, with a stand-in for named-checkconf."""

    def __init__(self, folder, monkeypatch, *, printed=PRINTED, told="", code=0, settings=1):
        binaries = folder / "bin"
        binaries.mkdir()
        for tool in ("sh", "awk", "cat", "dirname", "readlink"):
            (binaries / tool).symlink_to(shutil.which(tool))
        places = [folder / "bind/named.conf", folder / "named.conf"]
        places[0].parent.mkdir()
        for path in places[:settings]:
            path.write_text(f"// {PASSWORD}\n")
        if printed is not None:
            (binaries / "printed").write_text(printed)
            (binaries / "told").write_text(told)
            script = CHECKCONF.replace("$SETTINGS", str(places[0])).replace("$CODE", str(code))
            (binaries / "named-checkconf").write_text(script)
            (binaries / "named-checkconf").chmod(0o755)
        monkeypatch.setattr(commands, "BIND_CONFS", tuple(map(str, places)))
        self.places = places
        self.environment = {"PATH": str(binaries)}
        self.results = []

    async def run(self, command):
        # No program of this computer stands in for one the server does not have.
        arguments = [a.replace(":/usr/sbin:/sbin", "") for a in command.arguments]
        done = await asyncio.to_thread(
            subprocess.run,
            arguments,
            capture_output=True,
            text=True,
            env=self.environment,
            check=False,
        )
        self.results.append(CommandResult(done.returncode, done.stdout, done.stderr))
        return self.results[-1]


def read(session, spec=FACT):
    target = Target(SERVER, session, create_autospec(RootReader, instance=True))
    return asyncio.run(BindProbe().read(target, spec))


def unknown(session, spec=FACT):
    with pytest.raises(UnknownError) as raised:
        read(session, spec)
    return raised.value.unknown


def test_only_the_two_settings_leave_the_server(tmp_path, monkeypatch, caplog):
    """CHK-06: no name of a view, zone or key does, nor any other text of the settings."""
    caplog.set_level("DEBUG")
    server = FakeServer(tmp_path, monkeypatch, told=f"/etc/bind/x:1: option '{PASSWORD}' is old\n")
    assert read(server) is True
    [result] = server.results
    assert (result.exit_code, result.stderr) == (0, "")
    assert result.stdout.splitlines() == [
        "section\toptions",
        "dnssec-validation\tauto",
        "recursion\tno",
        "section\tview",
        "recursion\tyes",
        "section\tview",
        "exit\t0",
    ]
    assert PASSWORD not in caplog.text


@pytest.mark.parametrize(
    ("general", "views", "validates"),
    [
        # Debian's settings say nothing of either, and both are on in every version.
        ({}, [], True),
        ({"dnssec-validation": "auto"}, [], True),
        ({"dnssec-validation": "yes", "recursion": "yes"}, [], True),
        ({"dnssec-validation": "no"}, [], False),
        # Only authoritative: no client can make it look a name up.
        ({"recursion": "no"}, [], False),
        ({"recursion": "no", "dnssec-validation": "auto"}, [{}], False),
        # A view says otherwise than the options, and one that does both is enough.
        ({"recursion": "no"}, [{}, {"recursion": "yes"}], True),
        ({"dnssec-validation": "no"}, [{"dnssec-validation": "auto"}], True),
        ({}, [{"recursion": "no"}, {"dnssec-validation": "no"}], False),
        ({}, [{"recursion": "no"}, {}], True),
    ],
)
def test_one_view_that_looks_up_and_validates_is_enough(general, views, validates):
    """CVE-2023-50387, decided on 2026-12-22 (#206)."""
    assert BindSettings(general, tuple(views)).dnssec_validation() is validates


def test_words_inside_a_text_are_no_setting(tmp_path, monkeypatch):
    """named-checkconf prints a text of several lines as it is, quotes in it escaped."""
    printed = 'options {\n\thostname "a\\"b\n\trecursion no;\n";\n\trecursion yes;\n};\n'
    server = FakeServer(tmp_path, monkeypatch, printed=printed)
    assert read(server) is True
    assert "recursion\tno" not in server.results[0].stdout


def test_a_quote_left_open_is_unknown_and_hides_nothing(tmp_path, monkeypatch):
    """CHK-04: a warning may quote a name with a quote in it, and what follows is passed over."""
    told = "/etc/bind/named.conf:4: zone 'a\"b' is old\n"
    server = FakeServer(tmp_path, monkeypatch, told=told)
    assert unknown(server).reason is UnknownReason.COLLECTION_FAILED
    assert server.results[0].stdout.splitlines()[-1] == "exit\tunclear"


def test_a_server_without_bind_or_named_checkconf_is_unknown(tmp_path, monkeypatch):
    """CHK-04: BIND may be installed somewhere else, so nothing is said to be off."""
    for number, (changes, reason, detail) in enumerate(
        [
            ({"settings": 0}, UnknownReason.NOT_COLLECTED, "there are no BIND settings"),
            ({"printed": None}, UnknownReason.NOT_COLLECTED, "named-checkconf is not installed"),
            (
                {"settings": 2},
                UnknownReason.INCOMPLETE,
                "BIND's settings are in more than one place",
            ),
        ]
    ):
        folder = tmp_path / str(number)
        folder.mkdir()
        found = unknown(FakeServer(folder, monkeypatch, **changes))
        assert (found.subject, found.reason, found.detail) == (FACT.name, reason, detail)


def test_the_same_settings_by_another_name_are_one(tmp_path, monkeypatch):
    server = FakeServer(tmp_path, monkeypatch)
    server.places[1].symlink_to(server.places[0])
    assert read(server) is True


def test_settings_the_account_may_not_read_are_denied(tmp_path, monkeypatch):
    """As on RHEL, whose named.conf only root and the group of BIND may read."""
    server = FakeServer(tmp_path, monkeypatch)
    server.places[0].chmod(0)
    assert unknown(server).reason is UnknownReason.PERMISSION_DENIED


@pytest.mark.parametrize(
    ("told", "reason", "detail"),
    [
        (
            f"/etc/bind/named.conf:6: open: /etc/bind/{PASSWORD}: permission denied\n",
            UnknownReason.PERMISSION_DENIED,
            "",
        ),
        (
            f"/etc/bind/named.conf:6: open: /etc/bind/{PASSWORD}: file not found\n",
            UnknownReason.COLLECTION_FAILED,
            "named-checkconf does not take the settings",
        ),
        (
            f"/etc/bind/named.conf:1: unknown option '{PASSWORD}'\n",
            UnknownReason.COLLECTION_FAILED,
            "named-checkconf does not take the settings",
        ),
    ],
)
def test_settings_that_are_not_all_read_are_unknown(tmp_path, monkeypatch, told, reason, detail):
    """CHK-04: and no message holds anything of the settings (CHK-06)."""
    server = FakeServer(tmp_path, monkeypatch, printed="", told=told, code=1)
    found = unknown(server)
    assert (found.subject, found.reason, found.detail) == (FACT.name, reason, detail)
    assert PASSWORD not in server.results[0].stdout


def test_a_value_bind_does_not_have_is_unknown(tmp_path, monkeypatch):
    printed = f"options {{\n\trecursion {PASSWORD};\n}};\n"
    server = FakeServer(tmp_path, monkeypatch, printed=printed)
    assert unknown(server).detail == "not a value it can have"
    assert "recursion\tother" in server.results[0].stdout


def test_other_settings_are_refused():
    session = create_autospec(SshSession, instance=True)
    spec = FactSpec("named.x", "bind", "", FactType.TEXT, "secret", reason="r")
    assert unknown(session, spec).detail == "not a BIND setting"
    session.run.assert_not_called()


@pytest.mark.parametrize("output", ["", "\n", "exit\n", "section\toptions\n", "x" * 100])
def test_output_that_is_not_the_scripts_is_unknown(output):
    with pytest.raises(UnknownError):
        BindSettings.parse(output)
