import re
from collections.abc import Callable

from agent.access import OperatingSystem
from agent.ecosystems.apk_version import compare_apk
from agent.ecosystems.dpkg_version import compare_dpkg
from agent.ecosystems.ecosystem import Ecosystem
from agent.ecosystems.rpm_version import compare_rpm
from agent.results import UnknownError, UnknownReason

_COMPARE: dict[str, Callable[[str, str], int]] = {
    "Debian": compare_dpkg,
    "Ubuntu": compare_dpkg,
    "Red Hat": compare_rpm,
    "Rocky Linux": compare_rpm,
    "AlmaLinux": compare_rpm,
    "SUSE": compare_rpm,
    "openSUSE": compare_rpm,
    "Alpine": compare_apk,
}

# Names of the data in OSV that belong to one release, grouped by what the release is called here.
# Red Hat splits a release by repository and SUSE by module. A package does not say which one it
# came from, so a release is matched against all of them. Extended update support streams
# (rhel_eus), Ubuntu FIPS and Leap Micro are left out: their versions follow other streams.
_RELEASE_PATTERNS: dict[str, tuple[re.Pattern[str], str]] = {
    "Debian": (re.compile(r"Debian:(\d+)"), r"Debian:\1"),
    "Ubuntu": (re.compile(r"Ubuntu:(?:Pro:)?(\d+\.\d+(?::LTS)?)"), r"Ubuntu:\1"),
    "Red Hat": (
        re.compile(r"Red Hat:enterprise_linux:(\d+)::[a-z_]+"),
        r"Red Hat:enterprise_linux:\1",
    ),
    "Rocky Linux": (re.compile(r"Rocky Linux:(\d+)"), r"Rocky Linux:\1"),
    "AlmaLinux": (re.compile(r"AlmaLinux:(\d+)"), r"AlmaLinux:\1"),
    "SUSE": (
        re.compile(
            r"SUSE:Linux Enterprise (?:Server(?: for SAP Applications)?|Module for .+)"
            r" (\d+(?: SP\d+)?)(?:-LTSS)?"
        ),
        r"SUSE:Linux Enterprise Server \1",
    ),
    "openSUSE": (
        re.compile(r"openSUSE:(Leap \d+\.\d+|Tumbleweed)(?: NonFree)?"),
        r"openSUSE:\1",
    ),
    "Alpine": (re.compile(r"Alpine:(v\d+\.\d+)"), r"Alpine:\1"),
}


class DistroEcosystem(Ecosystem):
    """A Linux distribution. `distro_ids` are the ID values in /etc/os-release."""

    def __init__(self, name: str, *distro_ids: str) -> None:
        self.name, self.distro_ids = name, distro_ids

    def osv_names(self, system: OperatingSystem) -> tuple[str, ...]:
        """The OSV ecosystems for this release, e.g. Debian:12.

        The first is the release as packages name it, which `release` maps OSV names onto. Ubuntu
        LTS releases add the Ubuntu Pro data, which tells fixes only Ubuntu Pro has.

        Raises UnknownError with NO_ADVISORY_DATA for a release without data. Never substitute a
        similar release or distribution (VUL-02).
        """
        version = system.release
        name = self.name
        names: tuple[str, ...] = ()
        if name in ("Debian", "Red Hat", "Rocky Linux", "AlmaLinux"):
            if major := re.fullmatch(r"(\d+)(?:\.\d+)*", version):
                prefix = "Red Hat:enterprise_linux" if name == "Red Hat" else name
                names = (f"{prefix}:{major[1]}",)
        elif name == "Ubuntu":
            if found := re.fullmatch(r"(\d+)\.(\d+)", version):
                year, month = int(found[1]), found[2]
                if year % 2 == 0 and month == "04":
                    names = (f"Ubuntu:{version}:LTS", f"Ubuntu:Pro:{version}:LTS")
                else:
                    names = (f"Ubuntu:{version}",)
        elif name == "SUSE":
            if found := re.fullmatch(r"(\d+)(?:\.(\d+))?", version):
                service_pack = f" SP{found[2]}" if found[2] and found[2] != "0" else ""
                names = (f"SUSE:Linux Enterprise Server {found[1]}{service_pack}",)
        elif name == "openSUSE":
            if system.distro_id == "opensuse-tumbleweed":
                names = ("openSUSE:Tumbleweed",)
            elif re.fullmatch(r"\d+\.\d+", version):
                names = (f"openSUSE:Leap {version}",)
        # Alpine edge has versions such as 3.21_alpha20240923, and no data of its own.
        elif name == "Alpine" and (found := re.fullmatch(r"(\d+)\.(\d+)(?:\.\d+)*", version)):
            names = (f"Alpine:v{found[1]}.{found[2]}",)
        if not names:
            raise UnknownError(
                "distribution packages", UnknownReason.NO_ADVISORY_DATA, system.label
            )
        return names

    def release(self, osv_name: str) -> str | None:
        """The release an OSV ecosystem belongs to, as osv_names gives it first, or None.

        For example Red Hat:enterprise_linux:9::appstream and ::baseos both belong to
        Red Hat:enterprise_linux:9, and Ubuntu:Pro:22.04:LTS to Ubuntu:22.04:LTS.
        """
        pattern, release = _RELEASE_PATTERNS[self.name]
        match = pattern.fullmatch(osv_name)
        return match.expand(release) if match else None

    def needs_subscription(self, osv_name: str) -> bool:
        """Whether fixes in this OSV ecosystem need a paid subscription (Ubuntu Pro)."""
        return osv_name.startswith("Ubuntu:Pro:")

    def compare(self, first: str, second: str) -> int:
        return _COMPARE[self.name](first, second)

    def normalize(self, package: str) -> str:
        """Map binary names to the source names used in OSV, e.g. linux-signed-amd64 to linux.

        Collectors already give source names where OSV uses them. What is left is the signed
        kernel, which OSV lists under the kernel it was built from.
        """
        if self.name == "Debian" and (
            signed := re.fullmatch(r"linux-signed(-\d+\.\d+)?(-[a-z0-9]+)?", package)
        ):
            # Debian 11 also has the kernel of Debian 12, as linux-6.1.
            return f"linux{signed[1] or ''}"
        if self.name == "Ubuntu" and (signed := re.fullmatch(r"linux-signed(-.+)?", package)):
            return f"linux{signed[1] or ''}"
        return package
