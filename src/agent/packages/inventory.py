from dataclasses import dataclass

from agent.packages.package import Package
from agent.results import Unknown


@dataclass(frozen=True)
class Inventory:
    """Packages that were found, and what could not be searched or checked.

    Unknowns with the reason NOT_COVERED are software that was found but that nothing here can
    check (CHK-07). They are kept with the other unknowns, so snapshots store them alike.
    """

    packages: tuple[Package, ...] = ()
    unknowns: tuple[Unknown, ...] = ()
