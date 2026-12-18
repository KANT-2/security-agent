"""The upgrade testers (#60), by the container runtime chosen in VULN_AGENT_UPGRADE_TEST_RUNTIME,
and the package managers of runbooks (#61), by ecosystem."""

from agent.remediation.container_runtime import ContainerRuntime
from agent.remediation.container_upgrade_tester import ContainerUpgradeTester
from agent.remediation.no_upgrade_tester import NoUpgradeTester
from agent.remediation.package_manager import PackageManager
from agent.remediation.upgrade_tester import UpgradeTester

RUNTIMES = ("docker", "podman")


def upgrade_tester(runtime: str | None) -> UpgradeTester:
    """The tester for a runtime, or the one that only tells versions apart without a runtime."""
    if runtime is None:
        return NoUpgradeTester()
    if runtime not in RUNTIMES:
        raise ValueError(f"Unknown container runtime {runtime!r}. Available: {', '.join(RUNTIMES)}")
    return ContainerUpgradeTester(ContainerRuntime(runtime))


# Debian, Ubuntu, SUSE and Alpine findings name the source package, as OSV does. The commands find
# the installed packages built from it, so the administrator need not.
_APT = PackageManager(
    "apt",
    upgrade=(
        "sudo apt-get update",
        (
            "sudo apt-get install --only-upgrade $(dpkg-query -W"
            " -f='${{binary:Package}} ${{source:Package}}\\n' | awk '$2 == \"{package}\" {{print $1}}')"
        ),
    ),
    verify=(
        (
            "dpkg-query -W -f='${{binary:Package}} ${{Version}} ${{source:Package}}\\n'"
            " | awk '$3 == \"{package}\"'"
        ),
    ),
    rollback=("sudo apt-get install --allow-downgrades <binary package>={previous}",),
    notes=(
        "Each package built from {package} should show {version} or newer.",
        "Rolling back needs {previous} in the repositories or in /var/cache/apt/archives.",
    ),
    restart_check="sudo needrestart -r l",
)
_DNF = PackageManager(
    "dnf",
    upgrade=("sudo dnf upgrade -y '{package}-{version}'",),
    verify=("rpm -q {package}",),
    rollback=("sudo dnf downgrade '{package}-{previous}'",),
    notes=("rpm -q should show {version} or newer.",),
    restart_check="sudo dnf needs-restarting -s",
)
_ZYPPER = PackageManager(
    "zypper",
    upgrade=(
        "sudo zypper refresh",
        (
            "sudo zypper update $(rpm -qa --qf '%{{NAME}} %{{SOURCERPM}}\\n'"
            ' | awk \'{{sub(/-[^-]+-[^-]+\\.src\\.rpm$/, "", $2)}} $2 == "{package}" {{print $1}}\')'
        ),
    ),
    verify=(
        (
            "rpm -qa --qf '%{{NAME}} %{{VERSION}}-%{{RELEASE}} %{{SOURCERPM}}\\n'"
            " | grep ' {package}-[^-]*-[^-]*\\.src\\.rpm$'"
        ),
    ),
    rollback=("sudo zypper install --oldpackage '<binary package>-{previous}'",),
    notes=("Each package built from {package} should show {version} or newer.",),
    restart_check="sudo zypper ps -s",
)
_APK = PackageManager(
    "apk",
    upgrade=(
        "sudo apk update",
        (
            "sudo apk upgrade $(apk list --installed 2>/dev/null"
            " | awk '/\\{{{package}\\}}/ {{sub(/-[0-9].*/, \"\", $1); print $1}}')"
        ),
    ),
    verify=("apk list --installed 2>/dev/null | grep -F '{{{package}}}'",),
    rollback=("sudo apk add '<binary package>={previous}'",),
    notes=(
        "Each package built from {package} should show {version} or newer.",
        "Rolling back needs {previous} in the repositories or in the apk cache.",
    ),
)
_PIP = PackageManager(
    "pip",
    upgrade=("python3 -m pip install '{package}=={version}'",),
    verify=("python3 -m pip show {package}",),
    rollback=("python3 -m pip install '{package}=={previous}'",),
    notes=(
        "Run these with the Python environment the application uses, such as its virtualenv.",
        (
            "Update the version pinned in the application's requirements too, or the next deploy"
            " brings {previous} back."
        ),
    ),
)
_NPM = PackageManager(
    "npm",
    upgrade=("npm install '{package}@{version}'",),
    verify=("npm ls {package}",),
    rollback=("npm install '{package}@{previous}'",),
    notes=(
        (
            "Run these in the project's directory. A dependency of a dependency may need"
            " `npm update` or an override in package.json instead."
        ),
    ),
)

PACKAGE_MANAGERS: dict[str, PackageManager] = {
    "Debian": _APT,
    "Ubuntu": _APT,
    "Red Hat": _DNF,
    "Rocky Linux": _DNF,
    "AlmaLinux": _DNF,
    "SUSE": _ZYPPER,
    "openSUSE": _ZYPPER,
    "Alpine": _APK,
    "PyPI": _PIP,
    "npm": _NPM,
}


def package_manager(ecosystem: str) -> PackageManager | None:
    """The package manager of an OSV ecosystem such as Debian:12, or None if there is none."""
    return PACKAGE_MANAGERS.get(ecosystem.partition(":")[0])
