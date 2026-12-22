from collections import defaultdict
from dataclasses import dataclass

from agent.access import OperatingSystem, Target, commands
from agent.ecosystems import distro_ecosystem
from agent.packages.installed_package import InstalledPackage
from agent.packages.inventory import Inventory
from agent.packages.listing_error import empty_listing, listing_error, unreadable_entries
from agent.packages.outside_package import OutsidePackage
from agent.packages.package import Package
from agent.packages.package_collector import PackageCollector
from agent.results import Unknown, UnknownReason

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


_SUSE = frozenset({"SUSE", "openSUSE"})
# rpm lists the keys it trusts as packages of this name.
_KEYS = "gpg-pubkey\t"
# The packages that hold a kernel image. Red Hat 8 and later split kernel into kernel-core and
# kernel-modules; Red Hat 7 has kernel alone.
_RED_HAT_IMAGES = frozenset(
    {"kernel", "kernel-core", "kernel-rt", "kernel-rt-core", "kernel-debug", "kernel-debug-core"}
)
# SUSE names a kernel kernel-<flavor>, such as kernel-default or kernel-rt. These are not kernels.
_SUSE_NOT_IMAGES = frozenset({"devel", "source", "syms", "docs", "macros", "firmware"})


@dataclass(frozen=True)
class _Rpm:
    name: str
    version: str
    release: str
    arch: str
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
        vendor. They are kept with their own names and versions in `outside` too, to be matched
        against NVD (#108). The releases of every installed kernel go in `kernels`, to tell
        whether a newer one waits for a reboot.

        A listing without any package is unknown, and so are lines that cannot be read (CHK-04).
        """
        ecosystem = distro_ecosystem(system)
        release = ecosystem.osv_names(system)[0]
        result = await target.session.run(commands.list_rpm_packages())
        if result.exit_code != 0:
            raise listing_error(self.label, "rpm", result)
        lines = [line for line in result.stdout.splitlines() if line]
        read = [_parse(line) for line in lines if not line.startswith(_KEYS)]
        installed = [rpm for rpm in read if rpm is not None]
        if not installed:
            raise empty_listing(self.label, "rpm")
        kept, unknowns = _running_kernel_only(installed, system.running_kernel)
        unknowns += unreadable_entries(self.label, "rpm", len(read) - len(installed))
        vendors = _VENDORS[ecosystem.name]
        by_source = ecosystem.name in _SOURCE_NAMED
        packages = {
            Package(release, ecosystem.normalize(rpm.source if by_source else rpm.name), rpm.evr)
            for rpm in kept
            if rpm.vendor.startswith(vendors)
        }
        by_vendor: dict[str, set[str]] = defaultdict(set)
        outside = set()
        for rpm in kept:
            if not rpm.vendor.startswith(vendors):
                by_vendor[_label(rpm.vendor)].add(rpm.name)
                outside.add(OutsidePackage(self.name, rpm.name, rpm.evr, _label(rpm.vendor)))
        unknowns += tuple(
            Unknown(f"packages from {vendor}", UnknownReason.NOT_COVERED, ", ".join(sorted(names)))
            for vendor, names in sorted(by_vendor.items())
        )
        suse = ecosystem.name in _SUSE
        kernels = tuple(sorted({k for rpm in installed if (k := _kernel_release(rpm, suse))}))
        return Inventory(
            tuple(sorted(packages, key=_order)),
            unknowns,
            kernels,
            tuple(sorted(outside, key=lambda p: (p.name, p.version))),
            tuple(
                InstalledPackage(
                    ecosystem.normalize(rpm.source if by_source else rpm.name), rpm.name, rpm.evr
                )
                for rpm in installed
            ),
        )


def _parse(line: str) -> _Rpm | None:
    """The package of a line, or None if it cannot be read. One that names no source rpm, as some
    builders leave it out, is its own source."""
    fields = line.split("\t")
    if len(fields) != 7:
        return None
    name, epoch, version, release, arch, source_rpm, vendor = fields
    if not name or not version or not release:
        return None
    source = name
    if source_rpm.endswith(".rpm"):
        source = source_rpm.removesuffix(".rpm").rsplit(".", 1)[0].rsplit("-", 2)[0]
    evr = f"{version}-{release}" if epoch in ("", "0", "(none)") else f"{epoch}:{version}-{release}"
    return _Rpm(name, version, release, arch, evr, source, vendor)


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


def _kernel_release(rpm: _Rpm, suse: bool) -> str | None:
    """The release a kernel image runs as, as uname -r gives it, or None for any other package.

    Red Hat's kernel-core 5.14.0-427.13.1.el9_4 runs as 5.14.0-427.13.1.el9_4.x86_64, with
    +debug for a debug kernel. SUSE's kernel-default 5.14.21-150500.55.39.1 runs as
    5.14.21-150500.55.39-default, and so does kernel-default-base
    5.14.21-150500.55.39.1.150500.6.17.2, which minimal installs have in its place.
    """
    if not _is_kernel(rpm.source):
        return None
    if suse:
        # kernel-default-base holds the image of kernel-default on minimal installs.
        flavor = rpm.name.removeprefix("kernel-").removesuffix("-base")
        if rpm.name == flavor or flavor in _SUSE_NOT_IMAGES or "-" in flavor:
            return None
        return f"{rpm.version}-{_suse_build(rpm.release)}-{flavor}"
    if rpm.name not in _RED_HAT_IMAGES:
        return None
    debug = "+debug" if "-debug" in rpm.name else ""
    return f"{rpm.version}-{rpm.release}.{rpm.arch}{debug}"


def _runs(rpm: _Rpm, running: str) -> bool:
    """Red Hat runs 5.14.0-427.13.1.el9_4.x86_64 from release 427.13.1.el9_4. SUSE runs
    5.14.21-150500.55.39-default from release 150500.55.39.1, or 150500.55.39.1.150500.6.17.2
    for kernel-default-base."""
    if running.startswith(f"{rpm.version}-{rpm.release}."):
        return True
    return running.startswith(f"{rpm.version}-{_suse_build(rpm.release)}-")


def _suse_build(release: str) -> str:
    """The build of a SUSE kernel as uname -r gives it: 150500.55.39 from release 150500.55.39.1.

    kernel-default-base is built on its own and adds its release to the kernel's, both starting
    with the code of the service pack: 150500.55.39.1.150500.6.17.2 is kernel 150500.55.39.1. A
    code has five digits or more, so the 1 of Tumbleweed's 1.1 is not taken for one.
    """
    parts = release.split(".")
    code = parts[0]
    if len(code) >= 5 and code.isdigit() and code in parts[1:]:
        parts = parts[: parts.index(code, 1)]
    return ".".join(parts[:-1])


def _label(vendor: str) -> str:
    """A vendor as reports may show it. Servers write it, so keep it short and printable."""
    printable = "".join(character for character in vendor if character.isprintable()).strip()
    if printable in ("", "(none)"):
        return "no vendor"
    return printable[:64]


def _order(package: Package) -> tuple[str, str]:
    return package.name, package.version
