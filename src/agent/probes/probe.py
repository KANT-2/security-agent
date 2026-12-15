from abc import ABC, abstractmethod

from agent.access import Target
from agent.probes.fact_spec import FactSpec, Value


class Probe(ABC):
    name: str
    label: str

    @abstractmethod
    async def read(self, target: Target, spec: FactSpec) -> Value:
        """Read one fact of the catalog. Raises UnknownError if it cannot be read.

        Everything about what is read comes from `spec`, which only administrators write (CHK-06).
        It never names a host: every probe reads only from the target (SEC-02). File and response
        bodies never leave this method; only the value of `spec.key` does.
        """
