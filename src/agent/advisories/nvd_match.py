from dataclasses import dataclass

from agent.packages import OutsidePackage
from agent.results import Finding, Unknown


@dataclass(frozen=True)
class NvdMatch:
    """What matching packages of other repositories against NVD found (#108).

    `checked` are the packages the reviewed table maps, whether or not anything was found: they
    leave the "Not checked" list. What could not be decided for them is among `unknowns`.
    """

    findings: tuple[Finding, ...] = ()
    unknowns: tuple[Unknown, ...] = ()
    checked: tuple[OutsidePackage, ...] = ()
