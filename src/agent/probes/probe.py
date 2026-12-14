from abc import ABC, abstractmethod

from agent.access import Target
from agent.probes.observation import Observation


class Probe(ABC):
    name: str
    label: str

    @abstractmethod
    async def read(self, target: Target, subject: str) -> Observation:
        """Read one fact. Raises UnknownError if it cannot be read.

        `subject` never names a host: every probe reads only from the target (SEC-02).
        """
