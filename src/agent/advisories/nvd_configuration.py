from dataclasses import dataclass

from agent.advisories.nvd_node import NvdNode


@dataclass(frozen=True, slots=True)
class NvdConfiguration:
    """One configuration of an NVD record: its nodes joined by `operator` (#108).

    NVD gives no operator when there is one node. Two nodes joined by AND say that a product is
    affected when it runs on or with another, such as an operating system.
    """

    operator: str
    negate: bool
    nodes: tuple[NvdNode, ...]
