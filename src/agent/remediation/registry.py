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


# Stands in a command for a package the administrator has to name first.
BINARY_PACKAGE = "BINARY_PACKAGE"

# Debian, Ubuntu, SUSE and Alpine findings name the source package, as OSV does. The commands find
# the installed packages built from it, so the administrator need not. A value the commands cannot
# hold is never replaced with a placeholder in them: BINARY_PACKAGE is a plain word, so a command
# copied as it is fails instead of reading or writing a file as `<name>` would.
_DPKG_BINARIES = (
    "$(dpkg-query -W -f='${{binary:Package}} ${{source:Package}}\\n'"
    " | awk '$2 == \"{package}\" {{print $1}}')"
)
_RPM_BINARIES = (
    "$(rpm -qa --qf '%{{NAME}} %{{SOURCERPM}}\\n'"
    ' | awk \'{{sub(/-[^-]+-[^-]+\\.src\\.rpm$/, "", $2)}} $2 == "{package}" {{print $1}}\')'
)
# The third field of `apk list` is the origin in braces, compared as a string, not a pattern.
_APK_BINARIES = (
    "$(apk list --installed 2>/dev/null"
    ' | awk \'$3 == "{{{package}}}" {{sub(/-[0-9].*/, "", $1); print $1}}\')'
)
_APT = PackageManager(
    "apt",
    upgrade=(
        "sudo apt-get update",
        f"sudo apt-get install --only-upgrade {_DPKG_BINARIES}",
    ),
    verify=(
        (
            "dpkg-query -W -f='${{binary:Package}} ${{Version}} ${{source:Package}}\\n'"
            " | awk '$3 == \"{package}\"'"
        ),
    ),
    rollback=("sudo apt-get install --allow-downgrades BINARY_PACKAGE={previous}",),
    remove=(f"sudo apt-get purge {_DPKG_BINARIES}",),
    notes=(
        "Each package built from {package} should show {version} or newer.",
        "Replace BINARY_PACKAGE with each package the verify command lists.",
        "Rolling back needs {previous} in the repositories or in /var/cache/apt/archives.",
    ),
    restart_check="sudo needrestart -r l",
    # Settings an administrator changed are kept, and it stops rather than remove a package.
    unasked=(
        (
            "apt-get install ",
            (
                "apt-get -y --no-remove -o Dpkg::Options::=--force-confdef"
                " -o Dpkg::Options::=--force-confold install "
            ),
        ),
    ),
)
_DNF = PackageManager(
    "dnf",
    upgrade=("sudo dnf upgrade '{package}-{version}'",),
    verify=("rpm -q {package}",),
    rollback=("sudo dnf downgrade '{package}-{previous}'",),
    remove=("sudo dnf remove '{package}'",),
    notes=("rpm -q should show {version} or newer.",),
    restart_check="sudo dnf needs-restarting -s",
    unasked=(("dnf upgrade ", "dnf -y upgrade "), ("dnf downgrade ", "dnf -y downgrade ")),
)
_ZYPPER = PackageManager(
    "zypper",
    upgrade=(
        "sudo zypper refresh",
        f"sudo zypper update {_RPM_BINARIES}",
    ),
    verify=(
        (
            "rpm -qa --qf '%{{NAME}} %{{VERSION}}-%{{RELEASE}} %{{SOURCERPM}}\\n'"
            ' | awk \'{{source = $3; sub(/-[^-]+-[^-]+\\.src\\.rpm$/, "", source)}}'
            ' source == "{package}"\''
        ),
    ),
    rollback=("sudo zypper install --oldpackage 'BINARY_PACKAGE-{previous}'",),
    remove=(f"sudo zypper remove {_RPM_BINARIES}",),
    notes=(
        "Each package built from {package} should show {version} or newer.",
        "Replace BINARY_PACKAGE with each package the verify command lists.",
    ),
    restart_check="sudo zypper ps -s",
    unasked=(("zypper ", "zypper --non-interactive "),),
)
_APK = PackageManager(
    "apk",
    upgrade=(
        "sudo apk update",
        f"sudo apk upgrade {_APK_BINARIES}",
    ),
    verify=("apk list --installed 2>/dev/null | awk '$3 == \"{{{package}}}\"'",),
    rollback=("sudo apk add 'BINARY_PACKAGE={previous}'",),
    remove=(f"sudo apk del {_APK_BINARIES}",),
    notes=(
        "Each package built from {package} should show {version} or newer.",
        "Replace BINARY_PACKAGE with each package the verify command lists.",
        "Rolling back needs {previous} in the repositories or in the apk cache.",
    ),
)
_PIP = PackageManager(
    "pip",
    upgrade=("python3 -m pip install '{package}=={version}'",),
    verify=("python3 -m pip show {package}",),
    rollback=("python3 -m pip install '{package}=={previous}'",),
    remove=("python3 -m pip uninstall '{package}'",),
    notes=(
        "Run these with the Python environment the application uses, such as its virtualenv.",
        (
            "Update the version pinned in the application's requirements too, or the next deploy"
            " brings {previous} back."
        ),
    ),
    in_project=True,
)
_NPM = PackageManager(
    "npm",
    upgrade=("npm install '{package}@{version}'",),
    verify=("npm ls {package}",),
    rollback=("npm install '{package}@{previous}'",),
    remove=("npm uninstall '{package}'",),
    notes=(
        (
            "Run these in the project's directory. A dependency of a dependency may need"
            " `npm update` or an override in package.json instead."
        ),
    ),
    in_project=True,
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
