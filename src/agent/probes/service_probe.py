from agent.access import Target
from agent.probes.observation import Observation
from agent.probes.probe import Probe


class ServiceProbe(Probe):
    name = "service"
    label = "Service state"

    async def read(self, target: Target, subject: str) -> Observation:
        """Read a service by name. Values: exists, running."""
        raise NotImplementedError
