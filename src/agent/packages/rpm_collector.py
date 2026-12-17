from collections import defaultdict
from dataclasses import dataclass

from agent.access import OperatingSystem, Target, commands
from agent.ecosystems import distro_ecosystem
from agent.packages.inventory import Inventory
from agent.packages.package import Package
from agent.packages.package_collector import PackageCollector
from agent.results import Unknown, UnknownError, UnknownReason

RUNNING_KERNEL = "the running kernel"
NO_RUNNING_KERNEL = "no installed package provides the running kernel"

# OSV names SUSE packages by their source rpm, and Red Hat and its rebuilds by their binary rpm.
_SOURCE_NAMED = frozenset({"SUSE", "openSUSE"})

# The vendors of each distribution's own packages, by the start of the rpm Vendor tag. OSV lists
# only those. Packages of other vendors, such as EPEL's "Fedora Project", are not covered (CHK-07).
_VENDORS = {
    "Red Hat": ("Red Hat, Inc.",),
    "Rocky Linux": ("Rocky Enterprise Software Foundation",),
    "AlmaLinux": ("AlmaLinux",),
    "SUSE": ("SUSE LLC", "SUSE LINUX Products GmbH"),
    # Leap is built from SUSE Linux Enterprise packages.
    "openSUSE": ("openSUSE", "SUSE LLC", "SUSE LINUX Products GmbH"),
}


@dataclass(frozen=True)
class _Rpm:
    name: str
    version: str
    release: str
    evr: str
    source: str
    vendor: str


class RpmCollector(PackageCollector):
    name = "rpm"
    label = "RPM packages"
    distro_ids = frozenset(
        {"rhel", "rocky", "almalinux", "sles", "sles_sap", "opensuse-leap", "opensuse-tumbleweed"}
    )

    async def collect(self, target: Target, system: OperatingSystem) -> Inventory:
        """Of the kernel packages, include only the running one (VUL-02).

        Packages of other vendors than the distribution's are left out and reported as not
        covered, one entry for each vendor (CHK-07). That includes a running kernel of another
        vendor.
        """
        ecosystem = distro_ecosystem(system)
        release = ecosystem.osv_names(system)[0]
        result = await target.session.run(commands.list_rpm_packages())
        if result.exit_code != 0:
            raise UnknownError(
                self.label, UnknownReason.COLLECTION_FAILED, f"rpm exited with {result.exit_code}"
            )
        installed = [rpm for line in result.stdout.splitlines() if (rpm := _parse(line))]
        kept, unknowns = _running_kernel_only(installed, system.running_kernel)
        vendors = _VENDORS[ecosystem.name]
        by_source = ecosystem.name in _SOURCE_NAMED
        packages = {
            Package(release, ecosystem.normalize(rpm.source if by_source else rpm.name), rpm.evr)
            for rpm in kept
            if rpm.vendor.startswith(vendors)
        }
        by_vendor: dict[str, set[str]] = defaultdict(set)
        for rpm in kept:
            if not rpm.vendor.startswith(vendors):
                by_vendor[_label(rpm.vendor)].add(rpm.name)
        unknowns += tuple(
            Unknown(f"packages from {vendor}", UnknownReason.NOT_COVERED, ", ".join(sorted(names)))
            for vendor, names in sorted(by_vendor.items())
        )
        return Inventory(tuple(sorted(packages, key=_order)), unknowns)


def _parse(line: str) -> _Rpm | None:
    fields = line.split("\t")
    if len(fields) != 7:
        return None
    name, epoch, version, release, _, source_rpm, vendor = fields
    # gpg-pubkey entries are keys, not packages, and have no source.
    if not source_rpm.endswith(".rpm") or not version or not release:
        return None
    source = source_rpm.removesuffix(".rpm").rsplit(".", 1)[0].rsplit("-", 2)[0]
    evr = f"{version}-{release}" if epoch in ("", "0", "(none)") else f"{epoch}:{version}-{release}"
    return _Rpm(name, version, release, evr, source, vendor)


def _running_kernel_only(
    installed: list[_Rpm], running: str
) -> tuple[list[_Rpm], tuple[Unknown, ...]]:
    """Leave out kernel packages of other versions than the running one.

    Kernel packages are those built from a kernel source, such as kernel, kernel-rt or
    kernel-default. Firmware and live patches are not kernels and stay.
    """
    kernels = [rpm for rpm in installed if _is_kernel(rpm.source)]
    running_kernels = [rpm for rpm in kernels if _runs(rpm, running)]
    kept = [rpm for rpm in installed if not _is_kernel(rpm.source) or rpm in running_kernels]
    if kernels and not running_kernels:
        return kept, (Unknown(RUNNING_KERNEL, UnknownReason.INCOMPLETE, NO_RUNNING_KERNEL),)
    return kept, ()


def _is_kernel(source: str) -> bool:
    if source.startswith(("kernel-firmware", "kernel-livepatch")):
        return False
    return source == "kernel" or source.startswith("kernel-")


def _runs(rpm: _Rpm, running: str) -> bool:
    """Red Hat runs 5.14.0-427.13.1.el9_4.x86_64 from release 427.13.1.el9_4. SUSE runs
    5.14.21-150500.55.39-default from release 150500.55.39.1."""
    if running.startswith(f"{rpm.version}-{rpm.release}."):
        return True
    build = rpm.release.rsplit(".", 1)[0]
    return running.startswith(f"{rpm.version}-{build}-")


def _label(vendor: str) -> str:
    """A vendor as reports may show it. Servers write it, so keep it short and printable."""
    printable = "".join(character for character in vendor if character.isprintable()).strip()
    if printable in ("", "(none)"):
        return "no vendor"
    return printable[:64]


def _order(package: Package) -> tuple[str, str]:
    return package.name, package.version
