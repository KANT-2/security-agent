"""The supported ecosystems and how to select one."""

from agent.access import OperatingSystem
from agent.ecosystems.distro_ecosystem import DistroEcosystem
from agent.ecosystems.ecosystem import Ecosystem
from agent.ecosystems.language_ecosystem import LanguageEcosystem
from agent.results import UnknownError, UnknownReason

ECOSYSTEMS: dict[str, Ecosystem] = {
    ecosystem.name: ecosystem
    for ecosystem in (
        DistroEcosystem("Debian", "debian"),
        DistroEcosystem("Ubuntu", "ubuntu"),
        DistroEcosystem("Red Hat", "rhel"),
        DistroEcosystem("Rocky Linux", "rocky"),
        DistroEcosystem("AlmaLinux", "almalinux"),
        DistroEcosystem("SUSE", "sles", "sles_sap"),
        DistroEcosystem("openSUSE", "opensuse-leap", "opensuse-tumbleweed"),
        DistroEcosystem("Alpine", "alpine"),
        LanguageEcosystem("PyPI"),
        LanguageEcosystem("npm"),
        LanguageEcosystem("RubyGems"),
        LanguageEcosystem("Packagist"),
        LanguageEcosystem("NuGet"),
        LanguageEcosystem("Go"),
        LanguageEcosystem("crates.io"),
        LanguageEcosystem("Maven"),
    )
}


def get_ecosystem(osv_name: str) -> Ecosystem:
    """Return the ecosystem for an OSV name with or without a release, e.g. Debian:12."""
    name = osv_name.partition(":")[0]
    if name not in ECOSYSTEMS:
        raise ValueError(f"Unknown ecosystem {osv_name!r}. Available: {', '.join(ECOSYSTEMS)}")
    return ECOSYSTEMS[name]


def distro_ecosystem(system: OperatingSystem) -> DistroEcosystem:
    for ecosystem in ECOSYSTEMS.values():
        if isinstance(ecosystem, DistroEcosystem) and system.distro_id in ecosystem.distro_ids:
            return ecosystem
    raise UnknownError("distribution packages", UnknownReason.NO_ADVISORY_DATA, system.label)
