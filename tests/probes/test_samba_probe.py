"""CHK-01: the settings Samba uses, read by the real command from a stand-in for testparm.

The stand-in prints what testparm of Samba 4.24.10 printed for such settings (2026-12-21)."""

import asyncio
import shutil
import subprocess
from unittest.mock import create_autospec

import pytest

from agent.access import CommandResult, RootReader, SshSession, Target, commands
from agent.probes import FactSpec, FactType
from agent.probes.samba_probe import SAMBA_KEYS, SCHANNEL, SambaProbe
from agent.probes.samba_settings import SambaSettings
from agent.results import UnknownError, UnknownReason
from agent.servers import Server

SERVER = Server("files1", "files1.internal", "scan", "/keys/scan", "ssh-ed25519 AAAA")
PASSWORD = "not-a-real-password"
# It ends with 1 for the warning too. What it could not include is told only with -d 2.
TESTPARM = """#!/bin/sh
folder=$(dirname "$0")
case "$*" in
  "-d 2 -s $SETTINGS") cat "$folder/told" >&2; cat "$folder/used" ;;
  "-s -v $SETTINGS") cat "$folder/used" ;;
esac
exit 1
"""
TOLD = """Load smb config files from /etc/samba/smb.conf
Loaded services file OK.
WARNING: The 'netbios name' is too long (max. 15 chars).

Server role: ROLE_ACTIVE_DIRECTORY_DC

"""
USED = f"""# Global parameters
[global]
\tclient schannel = Yes
\tldap admin dn = cn=admin,{PASSWORD}
\tconfig file = 
\tnt pipe support = Yes
\tserver schannel = Auto
\tserver schannel require seal = Yes
\tvfs objects = 


[payroll]
\tcomment = {PASSWORD}
\tpath = /srv/payroll
"""


class FakeServer:
    """Runs the command on this computer, with a stand-in for testparm."""

    def __init__(self, folder, monkeypatch, *, used=USED, told=TOLD, settings="[global]\n"):
        binaries = folder / "bin"
        binaries.mkdir()
        for tool in ("sh", "grep", "awk", "cat", "dirname"):
            (binaries / tool).symlink_to(shutil.which(tool))
        path = folder / "samba" / "smb.conf"
        path.parent.mkdir()
        if settings is not None:
            path.write_text(settings)
        if used is not None:
            (binaries / "used").write_text(used)
            (binaries / "told").write_text(told)
            (binaries / "testparm").write_text(TESTPARM.replace("$SETTINGS", str(path)))
            (binaries / "testparm").chmod(0o755)
        monkeypatch.setattr(commands, "SAMBA_CONF", str(path))
        self.settings = path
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


def fact(key):
    choices = SCHANNEL if key == "server_schannel" else ()
    return FactSpec(f"samba.{key}", "samba", "", SAMBA_KEYS[key], key, choices=choices)


def read(session, spec):
    target = Target(SERVER, session, create_autospec(RootReader, instance=True))
    return asyncio.run(SambaProbe().read(target, spec))


def unknown(session, spec):
    with pytest.raises(UnknownError) as raised:
        read(session, spec)
    return raised.value.unknown


def test_the_values_samba_uses_are_read(tmp_path, monkeypatch):
    """Defaults too, whatever the version, and testparm's exit code of 1 does not matter."""
    server = FakeServer(tmp_path, monkeypatch)
    assert read(server, fact("server_schannel")) == "auto"
    assert read(server, fact("nt_pipe_support")) is True
    assert read(server, fact("fruit_default_options")) is False
    assert all(result.exit_code == 0 for result in server.results)


def test_only_the_value_of_the_key_leaves_the_probe(tmp_path, monkeypatch, caplog):
    """CHK-06: a password elsewhere in the settings does not even leave the server, nor does the
    name of a share."""
    caplog.set_level("DEBUG")
    server = FakeServer(tmp_path, monkeypatch, settings=f"[global]\n; {PASSWORD}\n")
    values = [read(server, fact(key)) for key in SAMBA_KEYS]
    printed = "".join(result.stdout + result.stderr for result in server.results)
    for text in (printed, repr(values), caplog.text):
        assert PASSWORD not in text
        assert "payroll" not in text


@pytest.mark.parametrize(
    ("general", "shares", "affected"),
    [
        # Both options have to be moved off their defaults (CVE-2021-44142).
        ({}, [{"vfs objects": "catia fruit streams_xattr"}], True),
        ({}, [{"vfs objects": "fruit", "fruit:metadata": "stream"}], True),
        ({}, [{"vfs objects": "fruit", "fruit:resource": "xattr"}], True),
        (
            {},
            [{"vfs objects": "fruit", "fruit:metadata": "stream", "fruit:resource": "stream"}],
            False,
        ),
        # A share takes from [global] what it does not set, and what it empties is not there.
        ({"vfs objects": "fruit"}, [{}], True),
        (
            {"vfs objects": "fruit", "fruit:metadata": "stream", "fruit:resource": "xattr"},
            [],
            False,
        ),
        (
            {"fruit:metadata": "stream", "fruit:resource": "xattr"},
            [{"vfs objects": "fruit", "fruit:metadata": "netatalk"}],
            True,
        ),
        (
            {"fruit:metadata": "stream", "fruit:resource": "xattr"},
            [{"vfs objects": ""}, {"vfs objects": "Fruit"}],
            False,
        ),
        ({}, [{"vfs objects": "acl_xattr"}], False),
        ({}, [], False),
    ],
)
def test_one_share_with_the_default_options_is_enough(general, shares, affected):
    assert SambaSettings(general, tuple(shares)).fruit_default_options() is affected


def test_a_server_without_samba_or_testparm_is_unknown(tmp_path, monkeypatch):
    """CHK-04: Samba may be installed somewhere else, so nothing is said to be off."""
    for number, (changes, reason, detail) in enumerate(
        [
            ({"settings": None}, UnknownReason.NOT_COLLECTED, "there are no Samba settings"),
            ({"used": None}, UnknownReason.NOT_COLLECTED, "testparm is not installed"),
        ]
    ):
        folder = tmp_path / str(number)
        folder.mkdir()
        found = unknown(FakeServer(folder, monkeypatch, **changes), fact("nt_pipe_support"))
        assert (found.reason, found.detail) == (reason, detail)


def test_settings_the_account_may_not_read_are_denied(tmp_path, monkeypatch):
    server = FakeServer(tmp_path, monkeypatch)
    server.settings.chmod(0)
    assert unknown(server, fact("nt_pipe_support")).reason is UnknownReason.PERMISSION_DENIED


@pytest.mark.parametrize(
    ("changes", "reason", "detail"),
    [
        # testparm prints nothing then, and what it says may quote the settings.
        (
            {"told": f"{PASSWORD}\nError loading services.\n", "used": ""},
            UnknownReason.COLLECTION_FAILED,
            "testparm could not load the settings",
        ),
        (
            {"settings": "[global]\n  Include = /etc/samba/%m.conf\n"},
            UnknownReason.INCOMPLETE,
            "Samba includes another file for each client",
        ),
        (
            {"told": f"Can't find include file /etc/samba/{PASSWORD}.conf\n{TOLD}"},
            UnknownReason.INCOMPLETE,
            "an included file could not be read",
        ),
        (
            {"used": USED.replace("config file = ", "config file = /srv/smb.conf")},
            UnknownReason.INCOMPLETE,
            "Samba takes its settings from another file",
        ),
        (
            {"used": USED.replace("\tserver schannel = Auto\n", "")},
            UnknownReason.NOT_COLLECTED,
            "Samba has no such setting",
        ),
        (
            {"used": USED.replace("schannel = Auto", f"schannel = {PASSWORD}")},
            UnknownReason.COLLECTION_FAILED,
            "not a value it can have",
        ),
        ({"used": ""}, UnknownReason.COLLECTION_FAILED, "unexpected testparm output"),
    ],
)
def test_what_testparm_cannot_tell_for_sure_is_unknown(
    tmp_path, monkeypatch, changes, reason, detail
):
    """CHK-04: and no message holds anything of the settings (CHK-06)."""
    found = unknown(FakeServer(tmp_path, monkeypatch, **changes), fact("server_schannel"))
    assert (found.subject, found.reason, found.detail) == ("samba.server_schannel", reason, detail)


def test_an_include_in_a_comment_is_none(tmp_path, monkeypatch):
    """Debian's settings come with one."""
    settings = ";   include = /home/samba/etc/smb.conf.%m\n# include = %m\n[global]\n"
    assert read(FakeServer(tmp_path, monkeypatch, settings=settings), fact("nt_pipe_support"))


def test_other_settings_are_refused():
    session = create_autospec(SshSession, instance=True)
    spec = FactSpec("samba.x", "samba", "", FactType.TEXT, "ldap admin dn", reason="r")
    assert unknown(session, spec).detail == "not a Samba setting"
    session.run.assert_not_called()


@pytest.mark.parametrize("output", ["", "\n", "loaded\n", "x" * 100])
def test_output_that_is_not_the_scripts_is_unknown(output):
    with pytest.raises(UnknownError):
        SambaSettings.parse(output)
