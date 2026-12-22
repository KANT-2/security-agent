"""#209: whether a fixed version can be had together with a server's other packages.

The scripts run with their real shell and a fake package manager: no container or internet.
"""

import re
import shutil
import subprocess
from dataclasses import replace
from datetime import UTC, datetime

import pytest

from agent.packages import InstalledPackage
from agent.remediation import (
    Restart,
    ServerImpact,
    Simulation,
    SimulationOutcome,
    UpgradeAnalyzer,
    UpgradeTestStore,
)
from agent.remediation.container_run import ContainerRun
from agent.remediation.container_runtime import ContainerRuntime
from agent.remediation.container_upgrade_tester import _TOGETHER, ContainerUpgradeTester
from agent.remediation.upgrade_analyzer import NO_BINARIES, NOT_NAMED
from agent.remediation.upgrade_target import UpgradeTarget
from agent.remediation.upgrade_tester import UpgradeTester
from agent.results import FixStatus

BINARIES = (
    InstalledPackage("openssl", "openssl", "3.0.11-1"),
    InstalledPackage("openssl", "libssl3", "3.0.11-1"),
    InstalledPackage("nginx", "nginx", "1.22.1-9"),
    InstalledPackage("acme", "acme-agent", "9"),
)
IMPACT = ServerImpact(
    "web1",
    "Debian:12",
    "openssl",
    "3.0.11-1",
    FixStatus.AVAILABLE,
    "3.0.15-1",
    None,
    Restart.LIBRARY_USERS,
    binaries=BINARIES,
)
TOGETHER = UpgradeTarget(
    "Debian:12", "openssl", "3.0.15-1", ("libssl3", "openssl"), ("acme-agent", "nginx")
)


class FakeTester(UpgradeTester):
    def __init__(self, simulation=None):
        self.targets = []
        self.simulation = simulation or Simulation.unknown("not run")

    def simulate(self, target):
        self.targets.append(target)
        return self.simulation


class Runtime(ContainerRuntime):
    def __init__(self, stdout, exit_code=0, stderr=""):
        super().__init__("docker")
        self.answer = ContainerRun(exit_code, stdout, stderr)

    def run(self, image, command):
        self.command = command
        return self.answer


def test_every_package_built_from_the_fixed_one_is_upgraded_beside_the_others():
    tester = FakeTester()
    test = UpgradeAnalyzer(tester).test(IMPACT)
    assert tester.targets == [UpgradeTarget("Debian:12", "openssl", "3.0.15-1"), TOGETHER]
    assert test.together == Simulation.unknown("not run")


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"binaries": None}, NO_BINARIES),
        ({"binaries": ()}, NOT_NAMED),
        ({"binaries": BINARIES[2:]}, NOT_NAMED),
        ({"binaries": BINARIES[:2]}, NOT_NAMED),
        # Not a package of the distribution, no fix to test, or installed beside the old one.
        ({"ecosystem": "PyPI"}, None),
        ({"location": "container web"}, None),
        ({"fix": FixStatus.NONE, "fixed_version": None}, None),
        ({"package": "linux"}, None),
    ],
)
def test_what_cannot_be_tested_is_unknown_or_has_no_such_test(change, reason):
    """CHK-04: nothing is told as passed without a test."""
    tester = FakeTester()
    test = UpgradeAnalyzer(tester).test(replace(IMPACT, **change))
    assert test.together == (None if reason is None else Simulation.unknown(reason))
    assert not any(target.others for target in tester.targets)


def test_a_name_no_package_manager_may_get_is_left_out_and_counted():
    """SEC-06: names come from the server."""
    odd = InstalledPackage("x", "-oDebug=1", "1")
    tester = FakeTester(Simulation(SimulationOutcome.PASSED, left_out=("acme-agent",)))
    test = UpgradeAnalyzer(tester).test(replace(IMPACT, binaries=(*BINARIES, odd)))
    assert tester.targets[1] == TOGETHER
    assert test.together.left_out == ("acme-agent", "-oDebug=1")


def simulate(runtime, target=TOGETHER):
    return ContainerUpgradeTester(runtime).simulate(target)


def test_names_reach_the_fixed_script_as_arguments():
    runtime = Runtime("left-out: acme-agent\nInst libssl3 (3.0.15-1 x)\nRemv curl [1]\n")
    found = simulate(runtime)
    assert runtime.command[:2] == ["sh", "-c"]
    assert "nginx" not in runtime.command[2]
    assert runtime.command[4:] == [
        "2",
        "acme-agent",
        "nginx",
        "libssl3=3.0.15-1",
        "openssl=3.0.15-1",
    ]
    assert found.outcome is SimulationOutcome.PASSED
    # What the image had or lacked says nothing of the server.
    assert (found.installed, found.upgraded, found.removed) == ((), (), ())
    assert found.left_out == ("acme-agent",)


def test_a_conflict_fails_and_names_what_would_go_of_the_server():
    failed = simulate(Runtime("Remv nginx [1]\nRemv curl [1]\n", 100, "E: held broken packages"))
    assert (failed.outcome, failed.reason) == (SimulationOutcome.FAILED, "E: held broken packages")
    assert failed.removed == ("nginx",)


def test_a_test_without_any_of_the_servers_packages_tells_nothing():
    nothing = simulate(Runtime("left-out: acme-agent\nleft-out: nginx\nInst openssl (3 x)\n"))
    assert nothing.outcome is SimulationOutcome.UNKNOWN
    missing = simulate(Runtime("", 100, "E: Version '3.0.15-1' for 'openssl' was not found"))
    assert missing.outcome is SimulationOutcome.UNKNOWN


def test_dnf_with_nothing_left_to_change_passes():
    target = replace(TOGETHER, ecosystem="Rocky Linux:9")
    assert simulate(Runtime("Nothing to do.\n"), target).outcome is SimulationOutcome.PASSED
    assert simulate(Runtime("", 1, "Error: conflicts"), target).outcome is SimulationOutcome.FAILED


# What each manager prints for the packages it knows, and the command that then installs.
KNOWN = {
    "apt-cache": ("dumpavail", "Package: nginx\nVersion: 1\n\nPackage: nginx-extra\n"),
    "dnf": ("repoquery", "nginx\n\nnginx-extra\n"),
    "zypper": (
        "search",
        "S | Name        | Summary | Type\n--+--\n  | nginx       | x | package\n",
    ),
    "apk": ("search", "nginx\nnginx-extra\n"),
}


@pytest.mark.parametrize("ecosystem", sorted(_TOGETHER))
def test_the_script_asks_for_what_the_repositories_have_and_names_the_rest(tmp_path, ecosystem):
    """Every script, run by a real shell with a fake package manager that prints what it gets."""
    folder = tmp_path / "bin"
    folder.mkdir()
    for tool in ("sed", "grep", "cut", "tr", "cat"):
        (folder / tool).symlink_to(shutil.which(tool))
    for name, (word, output) in KNOWN.items():
        (tmp_path / name).write_text(output)
        script = f'case "$*" in *{word}*) cat {tmp_path / name};; *) echo "ran: $*";; esac'
        (folder / name).write_text(f"#!/bin/sh\n{script}\n")
    (folder / "apt-get").write_text('#!/bin/sh\necho "ran: $*"\n')
    for file in folder.iterdir():
        if not file.is_symlink():
            file.chmod(0o755)
    script, joint = _TOGETHER[ecosystem]
    script = script.replace("/tmp/known", str(tmp_path / "known"))
    names = ["2", "nginx", "ngin.", f"openssl{joint}2"]
    done = subprocess.run(
        [shutil.which("sh"), "-c", script, "sh", *names],
        capture_output=True,
        text=True,
        env={"PATH": str(folder)},
        check=True,
    )
    lines = done.stdout.splitlines()
    assert "left-out: ngin." in lines, "names are compared whole, not as patterns"
    assert lines[-1].endswith(f" openssl{joint}2 nginx")
    assert re.search(r"(-s|--assumeno|--dry-run|--simulate)\b", lines[-1]), "it only simulates"


def test_tests_with_different_packages_are_kept_apart(database, empty_database):
    store = UpgradeTestStore(database)
    alone = UpgradeTarget("Debian:12", "openssl", "3.0.15-1")
    at = datetime(2026, 12, 22, tzinfo=UTC)
    passed = Simulation(SimulationOutcome.PASSED, image="debian:12", tested_at=at)
    together = replace(passed, outcome=SimulationOutcome.FAILED, left_out=("acme-agent",))
    store.add(alone, passed)
    store.add(TOGETHER, together)
    assert (store.get(alone), store.get(TOGETHER)) == (passed, together)
    assert store.get(replace(TOGETHER, others=("nginx",))) is None
