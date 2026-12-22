"""REM-01: what of a runbook can be run from the page, and how it is made to ask nothing."""

import subprocess

import pytest

from agent.remediation import (
    HeldBack,
    Impact,
    NoUpgradeTester,
    Restart,
    RunbookCommandKind,
    RunbookWriter,
    ServerImpact,
    ServiceState,
    UpgradeAnalyzer,
    check_command,
    runbook_commands,
)
from agent.results import FixStatus


def _commands(ecosystem, *, malicious=False, restart=Restart.LIBRARY_USERS, services=()):
    found = ServerImpact(
        "web1",
        ecosystem,
        "openssl",
        "3.0.1-1",
        FixStatus.AVAILABLE,
        "3.0.2-1",
        None,
        restart,
        services=services,
    )
    writer = RunbookWriter(UpgradeAnalyzer(NoUpgradeTester()))
    impact = Impact("CVE-2026-1", (found,), malicious=malicious)
    return runbook_commands(writer.write_for(impact, "web1"))


@pytest.mark.parametrize(
    ("ecosystem", "starts"),
    [
        ("Debian:12", ["sudo -n apt-get update", "packages=$(dpkg-query "]),
        ("Rocky Linux:9", ["sudo -n dnf -y upgrade "]),
        (
            "openSUSE:Leap 15.6",
            [
                "sudo -n zypper --non-interactive refresh",
                "packages=$(rpm -qa ",
            ],
        ),
        ("Alpine:v3.20", ["sudo -n apk update", "packages=$(apk list "]),
    ],
)
def test_upgrades_run_without_asking(ecosystem, starts):
    upgrades = [c for c in _commands(ecosystem) if c.kind is RunbookCommandKind.UPGRADE]
    assert [c.held for c in upgrades] == [None] * len(starts)
    for command, start in zip(upgrades, starts, strict=True):
        assert command.text.startswith(start)
        assert command.reason("CVE-2026-1") == "CVE-2026-1: upgrade openssl"


@pytest.mark.parametrize(
    ("ecosystem", "end"),
    [
        (
            "Debian:12",
            (
                "sudo -n apt-get -y --no-remove -o Dpkg::Options::=--force-confdef"
                " -o Dpkg::Options::=--force-confold install --only-upgrade "
            ),
        ),
        ("openSUSE:Leap 15.6", "sudo -n zypper --non-interactive update "),
        ("Alpine:v3.20", "sudo -n apk upgrade "),
    ],
)
def test_the_command_on_the_packages_found_asks_nothing_either(ecosystem, end):
    [*_, upgrade] = [c for c in _commands(ecosystem) if c.kind is RunbookCommandKind.UPGRADE]
    assert upgrade.text.endswith(f"); {end}${{packages:?none is installed}}")


@pytest.mark.parametrize("ecosystem", ["Debian:12", "SUSE:15", "Alpine:v3.20", "Rocky Linux:9"])
def test_what_can_run_is_whole_and_valid_bash(ecosystem):
    for command in _commands(ecosystem):
        check_command(command.text)
        if command.held is None:
            assert "BINARY_PACKAGE" not in command.text
            assert command.text.count("sudo ") == command.text.count("sudo -n ")
            # -n reads the command without running it.
            subprocess.run(["bash", "-n", "-c", command.text], check=True)


def test_commands_an_administrator_has_to_complete_or_watch_are_only_shown():
    held = {c.kind: c for c in _commands("Debian:12") if c.held}
    assert set(held) == {RunbookCommandKind.ROLLBACK}
    assert held[RunbookCommandKind.ROLLBACK].held is HeldBack.FILL_IN
    # As the runbook has it, to be run by hand, where it may ask.
    assert held[RunbookCommandKind.ROLLBACK].text.startswith("sudo apt-get install ")
    removal = [c for c in _commands("Debian:12", malicious=True) if c.held]
    assert [(c.kind, c.held) for c in removal] == [(RunbookCommandKind.REMOVE, HeldBack.REMOVAL)]
    assert {c.held for c in _commands("PyPI")} == {HeldBack.PROJECT}


def test_restarts_follow_the_steps():
    services = (ServiceState("nginx", True),)
    commands = _commands("Debian:12", restart=Restart.SERVICES, services=services)
    assert [(c.kind, c.step, c.text, c.held) for c in commands[-2:]] == [
        (RunbookCommandKind.RESTART, None, "sudo -n systemctl restart nginx", None),
        (RunbookCommandKind.RESTART, None, "systemctl is-active nginx", None),
    ]
