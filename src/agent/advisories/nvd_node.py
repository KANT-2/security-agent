from dataclasses import dataclass

from agent.advisories.nvd_cpe_match import NvdCpeMatch


@dataclass(frozen=True, slots=True)
class NvdNode:
    """A node of an NVD configuration: its CPEs joined by `operator`, OR or AND (#108)."""

    operator: str
    negate: bool
    matches: tuple[NvdCpeMatch, ...]
