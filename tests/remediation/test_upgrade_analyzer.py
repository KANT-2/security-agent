"""Upgrade tests: told from the versions, and simulated away from the servers (#60)."""

import json
import subprocess
from datetime import UTC, datetime

import pytest

from agent.remediation import (
    ChangeKind,
    ContainerRuntime,
    ContainerUpgradeTester,
    NoUpgradeTester,
    Restart,
    ServerImpact,
    Simulation,
    SimulationOutcome,
    UpgradeAnalyzer,
    UpgradeTarget,
    is_safe_package,
    upgrade_tester,
)
from agent.remediation.container_run import ContainerRun
from agent.remediation.container_upgrade_tester import image_of
from agent.remediation.no_upgrade_tester import NO_ENVIRONMENT
from agent.remediation.upgrade_analyzer import REJECTED
from agent.remediation.version_change import change_kind
from agent.results import FixStatus

APT_OUTPUT = """\
Reading package lists...
The following packages will be REMOVED:
  libssl1.1
The following packages will be upgraded:
  openssl
Inst libssl3 (3.0.13-1~deb12u1 Debian-Security:12/stable-security [amd64])
Inst openssl [3.0.11-1~deb12u2] (3.0.13-1~deb12u1 Debian-Security:12/stable-security [amd64])
Remv libssl1.1 [1.1.1w-0+deb11u1]
Conf openssl (3.0.13-1~deb12u1 Debian-Security:12/stable-security [amd64])
"""


def _impact(ecosystem="Debian:12", package="openssl", version="3.0.11-1~deb12u2", **changes):
    fields = {
        "server": "web1",
        "ecosystem": ecosystem,
        "package": package,
        "version": version,
        "fix": FixStatus.AVAILABLE,
        "fixed_version": "3.0.13-1~deb12u1",
        "location": None,
        "restart": Restart.LIBRARY_USERS,
    }
    return ServerImpact(**(fields | changes))


class FakeRuntime(ContainerRuntime):
    """Answers with fixed output and records what it was asked to run. No container starts."""

    def __init__(self, *runs, error=None):
        super().__init__("docker")
        self.runs = list(runs)
        self.error = error
        self.calls = []

    def run(self, image, command):
        self.calls.append((image, command))
        if self.error is not None:
            raise self.error
        return self.runs.pop(0)


@pytest.mark.parametrize(
    ("ecosystem", "installed", "fixed", "kind"),
    [
        # Only the distribution's revision: a backported fix.
        ("Ubuntu:22.04:LTS", "3.0.2-0ubuntu1.12", "3.0.2-0ubuntu1.15", ChangeKind.PATCH),
        ("Debian:12", "1:9.2p1-2+deb12u2", "1:9.2p1-2+deb12u3", ChangeKind.PATCH),
        ("Red Hat:enterprise_linux:9", "3.0.7-25.el9_3", "3.0.7-27.el9", ChangeKind.PATCH),
        ("Alpine:v3.19", "3.1.4-r5", "3.1.4-r6", ChangeKind.PATCH),
        # The upstream version moves.
        ("Debian:12", "3.0.11-1~deb12u2", "3.0.13-1~deb12u1", ChangeKind.UPSTREAM),
        ("Alpine:v3.19", "3.1.4-r5", "3.1.5-r0", ChangeKind.UPSTREAM),
        ("Debian:12", "2.4.57-2", "3.0.0-1", ChangeKind.MAJOR),
        ("Debian:12", "1:2.0-1", "2:1.0-1", ChangeKind.MAJOR),
        # Language packages: a new major version may not be compatible.
        ("PyPI", "4.2.1", "4.2.2", ChangeKind.UPSTREAM),
        ("PyPI", "3.2.25", "4.2.2", ChangeKind.MAJOR),
        ("npm", "0.21.1", "0.28.0", ChangeKind.MAJOR),
        ("npm", "4.17.20", "4.17.21", ChangeKind.UPSTREAM),
        ("PyPI", "4.2.1", None, ChangeKind.UNKNOWN),
    ],
)
def test_distribution_patch_is_told_apart_from_an_upstream_change(
    ecosystem, installed, fixed, kind
):
    assert change_kind(ecosystem, installed, fixed) is kind


def test_upgrade_shows_the_packages_it_would_remove():
    runtime = FakeRuntime(ContainerRun(0, APT_OUTPUT))
    simulation = ContainerUpgradeTester(runtime).simulate(
        UpgradeTarget("Debian:12", "openssl", "3.0.13-1~deb12u1")
    )
    assert simulation.outcome is SimulationOutcome.PASSED
    assert (simulation.installed, simulation.upgraded, simulation.removed) == (
        ("libssl3",),
        ("openssl",),
        ("libssl1.1",),
    )
    assert simulation.image == "docker.io/library/debian:12"
    [(_image, command)] = runtime.calls
    # The package reaches the fixed script as an argument, not as part of it (SEC-06).
    assert command[:2] == ["sh", "-c"]
    assert "openssl" not in command[2]
    assert command[-1] == "openssl=3.0.13-1~deb12u1"


def test_without_a_test_environment_the_simulation_is_unknown_with_its_reason():
    test = UpgradeAnalyzer(upgrade_tester(None)).test(_impact())
    assert test.change is ChangeKind.UPSTREAM
    assert test.simulation == Simulation.unknown(NO_ENVIRONMENT)
    assert isinstance(upgrade_tester(None), NoUpgradeTester)


@pytest.mark.parametrize(
    ("package", "version"),
    [
        ("openssl; rm -rf /", "3.0.13-1~deb12u1"),
        ("openssl", "3.0.13$(reboot)"),
        ("openssl", "--allow-downgrades"),
        ("-oDebug::pkgProblemResolver=1", "1"),
        ("open ssl", "1"),
    ],
)
def test_package_with_shell_characters_is_rejected_untested(package, version):
    runtime = FakeRuntime(ContainerRun(0, APT_OUTPUT))
    analyzer = UpgradeAnalyzer(ContainerUpgradeTester(runtime))
    test = analyzer.test(_impact(package=package, fixed_version=version))
    assert test.simulation == Simulation.unknown(REJECTED)
    assert runtime.calls == []


@pytest.mark.parametrize(
    ("ecosystem", "package", "version"),
    [
        ("Debian:12", "libssl3", "3.0.13-1~deb12u1"),
        ("Red Hat:enterprise_linux:9", "openssl", "1:3.0.7-27.el9"),
        ("Alpine:v3.19", "py3-pip", "23.3.1-r0"),
        ("PyPI", "Django", "4.2.2"),
        ("npm", "@babel/core", "7.24.0"),
        ("RubyGems", "aws-sdk-s3", "1.136.0.pre.beta"),
        ("Packagist", "symfony/http-kernel", "v5.4.21"),
        ("NuGet", "Microsoft.NETCore.App.Runtime.linux-x64", "8.0.0-rc.1+build"),
        ("Go", "github.com/docker/docker", "20.10.24+incompatible"),
        ("crates.io", "openssl-src", "111.25.0+1.1.1t"),
        ("Maven", "org.apache.logging.log4j:log4j-core", "2.17.1"),
        ("Maven", "org.springframework:spring-core", "6.1.0-M1"),
    ],
)
def test_names_of_each_ecosystem_are_accepted(ecosystem, package, version):
    assert is_safe_package(ecosystem, package, version)


@pytest.mark.parametrize(
    "ecosystem", ["RubyGems", "Packagist", "NuGet", "Go", "crates.io", "Maven"]
)
def test_ecosystems_without_a_test_image_say_so(ecosystem):
    """Their names pass, so the reason is the missing image, not the characters."""
    package = {"Packagist": "guzzlehttp/guzzle", "Maven": "org.example:rack"}.get(ecosystem, "rack")
    impact = _impact(ecosystem, package=package, version="1.0.0", fixed_version="1.0.1")
    test = UpgradeAnalyzer(ContainerUpgradeTester(FakeRuntime())).test(impact)
    assert test.simulation == Simulation.unknown(f"no test image for {ecosystem}")


def test_no_fixed_version_is_not_simulated():
    runtime = FakeRuntime()
    impact = _impact(fix=FixStatus.NONE, fixed_version=None)
    test = UpgradeAnalyzer(ContainerUpgradeTester(runtime)).test(impact)
    assert (test.change, test.simulation.outcome) == (ChangeKind.UNKNOWN, SimulationOutcome.UNKNOWN)
    assert "no fixed version" in test.simulation.reason
    assert runtime.calls == []


def test_ubuntu_pro_fix_is_not_simulated():
    impact = _impact("Ubuntu:22.04:LTS", fix=FixStatus.UBUNTU_PRO_ONLY)
    test = UpgradeAnalyzer(ContainerUpgradeTester(FakeRuntime())).test(impact)
    assert "ubuntu pro only" in test.simulation.reason


@pytest.mark.parametrize(
    ("ecosystem", "image"),
    [
        ("Ubuntu:22.04:LTS", "docker.io/library/ubuntu:22.04"),
        ("Red Hat:enterprise_linux:9::appstream", "registry.access.redhat.com/ubi9/ubi"),
        ("Alpine:v3.19", "docker.io/library/alpine:3.19"),
        ("openSUSE:Leap 15.5", "registry.opensuse.org/opensuse/leap:15.5"),
        ("Ubuntu:Pro:22.04:LTS", None),
        ("SUSE:Linux Enterprise Server 15 SP5", None),
    ],
)
def test_each_release_is_tested_in_its_own_image(ecosystem, image):
    assert image_of(ecosystem) == image


def test_release_without_an_image_is_unknown():
    runtime = FakeRuntime()
    target = UpgradeTarget("SUSE:Linux Enterprise Server 15 SP5", "openssl", "3.0.8-150500.5.27.1")
    simulation = ContainerUpgradeTester(runtime).simulate(target)
    assert simulation.outcome is SimulationOutcome.UNKNOWN
    assert runtime.calls == []


def test_failure_keeps_the_package_managers_error_line():
    output = "E: Unable to correct problems, you have held broken packages."
    runtime = FakeRuntime(ContainerRun(100, "", output))
    simulation = ContainerUpgradeTester(runtime).simulate(
        UpgradeTarget("Debian:12", "openssl", "3.0.13-1~deb12u1")
    )
    assert simulation.outcome is SimulationOutcome.FAILED
    assert simulation.reason == output


def test_package_missing_from_the_image_is_unknown_and_not_a_failure():
    runtime = FakeRuntime(ContainerRun(100, "", "E: Unable to locate package openssh"))
    simulation = ContainerUpgradeTester(runtime).simulate(
        UpgradeTarget("Debian:12", "openssh", "1:9.2p1-2+deb12u3")
    )
    assert simulation.outcome is SimulationOutcome.UNKNOWN
    assert "no such package" in simulation.reason


@pytest.mark.parametrize(
    "error", [FileNotFoundError(2, "No such file or directory"), TimeoutError("ran too long")]
)
def test_runtime_that_cannot_run_is_unknown(error):
    runtime = FakeRuntime(error=error)
    simulation = ContainerUpgradeTester(runtime).simulate(
        UpgradeTarget("Debian:12", "openssl", "3.0.13-1~deb12u1")
    )
    assert simulation.outcome is SimulationOutcome.UNKNOWN
    assert simulation.reason


def test_dnf_plan_is_read_although_it_is_aborted():
    output = """\
Dependencies resolved.
================================================================================
 Package            Arch       Version              Repository            Size
================================================================================
Upgrading:
 openssl            x86_64     1:3.0.7-27.el9       baseos               1.2 M
Installing dependencies:
 openssl-fips-provider
                    x86_64     3.0.7-2.el9          baseos               9.4 k
Removing dependent packages:
 compat-openssl11   x86_64     1:1.1.1k-4.el9_0     @appstream           3.6 M

Transaction Summary
================================================================================
Operation aborted.
"""
    runtime = FakeRuntime(ContainerRun(1, output))
    simulation = ContainerUpgradeTester(runtime).simulate(
        UpgradeTarget("Rocky Linux:9", "openssl", "1:3.0.7-27.el9")
    )
    assert simulation.outcome is SimulationOutcome.PASSED
    assert (simulation.installed, simulation.upgraded, simulation.removed) == (
        ("openssl-fips-provider",),
        ("openssl",),
        ("compat-openssl11",),
    )
    assert runtime.calls[0][1][-1] == "openssl-1:3.0.7-27.el9"


def test_apk_zypper_pip_and_npm_plans_are_read():
    cases = [
        (
            "Alpine:v3.19",
            "(1/2) Upgrading musl (1.2.4-r1 -> 1.2.4-r2)\n(2/2) Purging libc-utils (0.7.2-r5)\n",
            ((), ("musl",), ("libc-utils",)),
        ),
        (
            "openSUSE:Leap 15.5",
            (
                "The following 2 packages are going to be REMOVED:\n  libfoo1 libbar2\n\n"
                "The following package is going to be UPGRADED:\n  openssl-3\n"
            ),
            ((), ("openssl-3",), ("libfoo1", "libbar2")),
        ),
        (
            "PyPI",
            json.dumps({"install": [{"metadata": {"name": "Django", "version": "4.2.2"}}]}),
            (("Django",), (), ()),
        ),
        (
            "npm",
            "add lodash 4.17.21\nchange left-pad 1.0.0 => 1.3.0\n",
            (("lodash",), ("left-pad",), ()),
        ),
    ]
    for ecosystem, output, expected in cases:
        simulation = ContainerUpgradeTester(FakeRuntime(ContainerRun(0, output))).simulate(
            UpgradeTarget(ecosystem, "pkg", "1.0")
        )
        changes = (simulation.installed, simulation.upgraded, simulation.removed)
        assert (simulation.outcome, changes) == (SimulationOutcome.PASSED, expected), ecosystem


def test_language_packages_are_resolved_without_running_their_code():
    # A source distribution runs its build code even in pip's dry run.
    runtime = FakeRuntime(
        ContainerRun(1, "", "ERROR: Could not find a version that satisfies the requirement"),
        ContainerRun(0, "add left-pad 1.3.0\n"),
    )
    tester = ContainerUpgradeTester(runtime)
    pip = tester.simulate(UpgradeTarget("PyPI", "sdist-only", "1.0"))
    tester.simulate(UpgradeTarget("npm", "left-pad", "1.3.0"))
    [(_, pip_command), (_, npm_command)] = runtime.calls
    assert pip_command[pip_command.index("--only-binary") + 1] == ":all:"
    assert "--ignore-scripts" in npm_command
    assert pip.outcome is SimulationOutcome.UNKNOWN


def test_container_runtime_passes_arguments_without_a_shell(monkeypatch):
    seen = {}

    def run(argv, **kwargs):
        seen["argv"], seen["kwargs"] = argv, kwargs
        return subprocess.CompletedProcess(argv, 0, "out", "err")

    monkeypatch.setattr(subprocess, "run", run)
    done = ContainerRuntime("podman").run("docker.io/library/debian:12", ["echo", "$(id)"])
    assert done == ContainerRun(0, "out", "err")
    assert seen["argv"][:3] == ["podman", "run", "--rm"]
    assert seen["argv"][-3:] == ["docker.io/library/debian:12", "echo", "$(id)"]
    assert "shell" not in seen["kwargs"]


def test_container_that_runs_too_long_is_removed(monkeypatch):
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        if argv[1] == "run":
            raise subprocess.TimeoutExpired(argv, 1)
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(TimeoutError):
        ContainerRuntime("docker", timeout=1).run("img", ["true"])
    name = calls[0][calls[0].index("--name") + 1]
    assert calls[1] == ["docker", "rm", "--force", name]


def test_unknown_runtime_is_refused():
    with pytest.raises(ValueError, match="Unknown container runtime"):
        upgrade_tester("lxc")


def test_runtime_setting(monkeypatch):
    from agent.settings import upgrade_test_runtime

    monkeypatch.setenv("VULN_AGENT_UPGRADE_TEST_RUNTIME", "")
    assert upgrade_test_runtime() is None
    monkeypatch.setenv("VULN_AGENT_UPGRADE_TEST_RUNTIME", "podman")
    assert upgrade_test_runtime() == "podman"
    monkeypatch.setenv("VULN_AGENT_UPGRADE_TEST_RUNTIME", "sh -c x")
    with pytest.raises(ValueError):
        upgrade_test_runtime()


def test_simulation_time_is_recorded():
    before = datetime.now(UTC)
    simulation = ContainerUpgradeTester(FakeRuntime(ContainerRun(0, APT_OUTPUT))).simulate(
        UpgradeTarget("Debian:12", "openssl", "3.0.13-1~deb12u1")
    )
    assert simulation.tested_at >= before
