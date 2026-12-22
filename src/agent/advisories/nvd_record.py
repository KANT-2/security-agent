from dataclasses import dataclass

from agent.advisories.cpe import Cpe
from agent.advisories.nvd_configuration import NvdConfiguration
from agent.results import Severity


@dataclass(frozen=True, slots=True)
class NvdRecord:
    """What is kept of one CVE from NVD, to match software that OSV does not cover (#108).

    `last_modified` is NVD's time as it writes it, such as 2026-06-16T21:47:34.460: of two copies
    of a record, the later one is kept. A rejected record, or one without an application CPE, is
    not kept: it stays only as a mark that this copy was seen, so an older copy cannot come back.
    """

    id: str
    last_modified: str
    published: str = ""
    description: str = ""
    rejected: bool = False
    configurations: tuple[NvdConfiguration, ...] = ()
    severity: Severity | None = None

    @property
    def products(self) -> frozenset[tuple[str, str]]:
        """The vendor and product of each application CPE that is vulnerable, as NVD spells them."""
        products = set()
        for configuration in self.configurations:
            for node in configuration.nodes:
                for match in node.matches:
                    cpe = Cpe.parse(match.criteria)
                    if match.vulnerable and cpe is not None and cpe.part == "a":
                        products.add((cpe.vendor, cpe.product))
        return frozenset(products)

    @property
    def kept(self) -> bool:
        return not self.rejected and bool(self.products)
