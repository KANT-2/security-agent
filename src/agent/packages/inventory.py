from dataclasses import dataclass

from agent.packages.package import Package
from agent.results import Unknown


@dataclass(frozen=True)
class Inventory:
    """Packages that were found, and places that could not be searched."""

    packages: tuple[Package, ...] = ()
    unknowns: tuple[Unknown, ...] = ()
