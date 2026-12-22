import re
from collections.abc import Callable
from datetime import UTC, datetime

from agent.remediation.container_runtime import ContainerRuntime
from agent.remediation.package_changes import (
    Changes,
    apk_changes,
    apt_changes,
    dnf_changes,
    npm_changes,
    pip_changes,
    zypper_changes,
)
from agent.remediation.simulation import Simulation
from agent.remediation.simulation_outcome import SimulationOutcome
from agent.remediation.upgrade_target import UpgradeTarget
from agent.remediation.upgrade_tester import UpgradeTester

# The official image of each release, by the OSV ecosystem it is named by. Names are written out
# in full, as podman does not guess registries. Ubuntu Pro and SUSE Linux Enterprise need a
# subscription, so they have no image.
_IMAGES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"Debian:(\d+)"), r"docker.io/library/debian:\1"),
    (re.compile(r"Ubuntu:(\d+\.\d+)(?::LTS)?"), r"docker.io/library/ubuntu:\1"),
    (
        re.compile(r"Red Hat:enterprise_linux:(\d+)(?:::\w+)?"),
        r"registry.access.redhat.com/ubi\1/ubi",
    ),
    (re.compile(r"Rocky Linux:(\d+)"), r"docker.io/rockylinux/rockylinux:\1"),
    (re.compile(r"AlmaLinux:(\d+)"), r"docker.io/library/almalinux:\1"),
    (re.compile(r"openSUSE:Leap (\d+\.\d+)"), r"registry.opensuse.org/opensuse/leap:\1"),
    (re.compile(r"openSUSE:Tumbleweed"), r"registry.opensuse.org/opensuse/tumbleweed"),
    (re.compile(r"Alpine:v(\d+\.\d+)"), r"docker.io/library/alpine:\1"),
    (re.compile(r"PyPI"), r"docker.io/library/python:3-slim"),
    (re.compile(r"npm"), r"docker.io/library/node:lts-slim"),
)

Command = Callable[[str, str], list[str]]


def _shell(script: str) -> Command:
    # The script is fixed; the package reaches it as "$1", an argument, never as script text.
    return lambda package, version: ["sh", "-c", script, "sh", f"{package}={version}"]


_APT = _shell('apt-get update -qq >/dev/null && apt-get install -s -y "$1"')
_APK = _shell('apk update -q >/dev/null && apk add --simulate "$1"')


def _rpm(package: str, version: str) -> list[str]:
    return ["sh", "-c", 'dnf install -y --assumeno "$1"', "sh", f"{package}-{version}"]


def _zypper(package: str, version: str) -> list[str]:
    return ["zypper", "--non-interactive", "install", "--dry-run", f"{package}={version}"]


def _pip(package: str, version: str) -> list[str]:
    # Even a dry run builds a source distribution to read its dependencies, which runs code from
    # the package. Wheels only: a version without one is reported as not found, and so unknown.
    return [
        "pip",
        "install",
        "--dry-run",
        "--only-binary",
        ":all:",
        "--quiet",
        "--no-input",
        "--disable-pip-version-check",
        "--report",
        "-",
        f"{package}=={version}",
    ]


def _npm(package: str, version: str) -> list[str]:
    # No install scripts: nothing from the package runs.
    return [
        "npm",
        "install",
        "--dry-run",
        "--ignore-scripts",
        "--no-audit",
        "--no-fund",
        f"{package}@{version}",
    ]


# Together with a server's packages (#209): its other packages are asked for by name along with the
# fixed version, so the package manager fails if it cannot have them all. Names its repositories do
# not have are printed and left out. The arguments are the number of other names, those names, and
# then what to upgrade; the scripts are fixed, and names reach them as arguments alone.
_LEFT_OUT = "left-out: "
_KEEP_KNOWN = f"""
n=$1; shift
while [ "$n" -gt 0 ]; do
  name=$1; shift; n=$((n - 1))
  if grep -Fxq -- "$name" /tmp/known; then set -- "$@" "$name"; else echo "{_LEFT_OUT}$name"; fi
done
"""
_APT_TOGETHER = (
    "apt-get update -qq >/dev/null || exit 1\n"
    "apt-cache dumpavail | sed -n 's/^Package: //p' >/tmp/known"
    f"{_KEEP_KNOWN}"
    'apt-get install -s -y "$@"'
)
_DNF_TOGETHER = (
    "dnf repoquery -q --qf '%{name}\n' >/tmp/known || exit 1"
    f"{_KEEP_KNOWN}"
    # The image may have a small variant of a package, such as curl-minimal, which has to go.
    'dnf install -y --assumeno --allowerasing "$@"'
)
_ZYPPER_TOGETHER = (
    "zypper --quiet --non-interactive search --type package"
    " | cut -d '|' -f 2 | tr -d ' ' >/tmp/known"
    f"{_KEEP_KNOWN}"
    'zypper --non-interactive install --dry-run --force-resolution "$@"'
)
_APK_TOGETHER = (
    "apk update -q >/dev/null && apk search -q >/tmp/known || exit 1"
    f"{_KEEP_KNOWN}"
    'apk add --simulate "$@"'
)
# The script, and what is between a name and its version.
_TOGETHER = {
    "Debian": (_APT_TOGETHER, "="),
    "Ubuntu": (_APT_TOGETHER, "="),
    "Red Hat": (_DNF_TOGETHER, "-"),
    "Rocky Linux": (_DNF_TOGETHER, "-"),
    "AlmaLinux": (_DNF_TOGETHER, "-"),
    "openSUSE": (_ZYPPER_TOGETHER, "="),
    "Alpine": (_APK_TOGETHER, "="),
}

# The command and the reading of its output, by the ecosystem without its release.
_MANAGERS: dict[str, tuple[Command, Callable[[str], Changes]]] = {
    "Debian": (_APT, apt_changes),
    "Ubuntu": (_APT, apt_changes),
    "Red Hat": (_rpm, dnf_changes),
    "Rocky Linux": (_rpm, dnf_changes),
    "AlmaLinux": (_rpm, dnf_changes),
    "openSUSE": (_zypper, zypper_changes),
    "Alpine": (_APK, apk_changes),
    "PyPI": (_pip, pip_changes),
    "npm": (_npm, npm_changes),
}

# What package managers say when the image's repositories have no such package or version. The
# test then tells nothing about the upgrade: the server may use other repositories.
_NOT_FOUND = re.compile(
    r"Unable to locate package|Version '.*' for '.*' was not found|has no installation candidate"
    r"|No match for argument|Unable to find a match|No provider of|not found in package names"
    r"|unable to select packages|No matching distribution found|Could not find a version"
    r"|ETARGET|E404",
    re.IGNORECASE,
)
_ERROR = re.compile(r"^(E:|Error:?|ERROR:?|npm ERR!|npm error|Problem:?)\s*(.*)", re.MULTILINE)
_REASON_LENGTH = 200


class ContainerUpgradeTester(UpgradeTester):
    """Simulates the upgrade in a container of the server's release, with its package manager's
    dry run (#60). Turned on by VULN_AGENT_UPGRADE_TEST_RUNTIME.

    The container starts from the release's official image, so the server's other packages,
    settings and data are not there: a pass says only that the package manager would install the
    fixed version, and what it would change along with it in a fresh system of that release.
    With a server's other packages in the target, it says whether they and the fixed version can
    be installed together, at the versions the repositories have now (#209).
    What cannot be tested is unknown with its reason (CHK-04).
    """

    def __init__(self, runtime: ContainerRuntime) -> None:
        self.runtime = runtime

    def simulate(self, target: UpgradeTarget) -> Simulation:
        image = image_of(target.ecosystem)
        manager = _MANAGERS.get(target.ecosystem.partition(":")[0])
        if image is None or manager is None:
            return Simulation.unknown(f"no test image for {target.ecosystem}")
        command, read = manager
        tested_at = datetime.now(UTC)
        try:
            run = self.runtime.run(image, _command(target, command))
        except TimeoutError as error:
            return Simulation.unknown(str(error))
        except OSError as error:
            return Simulation.unknown(f"the container runtime could not run: {error.strerror}")
        output = f"{run.stdout}\n{run.stderr}"
        if _NOT_FOUND.search(output):
            return Simulation(
                SimulationOutcome.UNKNOWN,
                reason="the test image's repositories have no such package or version",
                image=image,
                tested_at=tested_at,
            )
        left_out = tuple(
            line.removeprefix(_LEFT_OUT)
            for line in run.stdout.splitlines()
            if target.others and line.startswith(_LEFT_OUT)
        )
        if target.others and len(left_out) == len(target.others):
            return Simulation(
                SimulationOutcome.UNKNOWN,
                reason="the test image's repositories have none of the server's other packages",
                image=image,
                tested_at=tested_at,
                left_out=left_out,
            )
        try:
            installed, upgraded, removed = read(run.stdout)
        except (ValueError, KeyError, TypeError):
            return Simulation(
                SimulationOutcome.UNKNOWN,
                reason="the package manager's output could not be read",
                image=image,
                tested_at=tested_at,
            )
        if target.others:
            # What the image lacks of the server's own packages says nothing of the upgrade.
            own = {*target.others, *target.binaries}
            installed, upgraded = (), ()
            removed = tuple(name for name in removed if name in own)
        if _failed(target, run.exit_code, output):
            return Simulation(
                SimulationOutcome.FAILED,
                installed,
                upgraded,
                removed,
                _reason(output, run.exit_code),
                image,
                tested_at,
                left_out,
            )
        return Simulation(
            SimulationOutcome.PASSED, installed, upgraded, removed, "", image, tested_at, left_out
        )


def image_of(ecosystem: str) -> str | None:
    """The test image of an OSV ecosystem such as Debian:12, or None if there is none."""
    for pattern, image in _IMAGES:
        if found := pattern.fullmatch(ecosystem):
            return found.expand(image)
    return None


def _command(target: UpgradeTarget, alone: Command) -> list[str]:
    if not target.others:
        return alone(target.package, target.version)
    script, joint = _TOGETHER[target.ecosystem.partition(":")[0]]
    upgraded = [f"{name}{joint}{target.version}" for name in target.binaries]
    return ["sh", "-c", script, "sh", str(len(target.others)), *target.others, *upgraded]


def _failed(target: UpgradeTarget, exit_code: int, output: str) -> bool:
    if target.ecosystem.partition(":")[0] in ("Red Hat", "Rocky Linux", "AlmaLinux"):
        # --assumeno always exits with 1. The plan was made if dnf got as far as aborting it.
        return not re.search(r"Operation aborted|^Nothing to do", output, re.MULTILINE) or bool(
            _ERROR.search(output)
        )
    return exit_code != 0


def _reason(output: str, exit_code: int) -> str:
    """The package manager's first error line, shortened. It comes from the test container."""
    found = _ERROR.search(output)
    line = " ".join(found[0].split()) if found else f"the package manager exited with {exit_code}"
    return line if len(line) <= _REASON_LENGTH else line[: _REASON_LENGTH - 1] + "…"
