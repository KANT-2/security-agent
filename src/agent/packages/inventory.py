from dataclasses import dataclass

from agent.packages.package import Package
from agent.results import Unknown


@dataclass(frozen=True)
class Inventory:
    """Packages that were found, and what could not be searched or checked.

    Unknowns with the reason NOT_COVERED are software that was found but that nothing here can
    check (CHK-07). They are kept with the other unknowns, so snapshots store them alike.

    `kernels` are the releases, as uname -r gives them, of every installed kernel, or None if they
    were not read. Only the running kernel is among the packages (VUL-02); the others only tell
    whether a newer kernel waits for a reboot (#59).
    """

    packages: tuple[Package, ...] = ()
    unknowns: tuple[Unknown, ...] = ()
    kernels: tuple[str, ...] | None = None
