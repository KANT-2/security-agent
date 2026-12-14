from agent.access import Target
from agent.probes.observation import Observation
from agent.probes.probe import Probe


class TcpProbe(Probe):
    name = "tcp"
    label = "TCP port and banner"

    async def read(self, target: Target, subject: str) -> Observation:
        """Read a port by number, from outside the server. Values: open, banner.

        Only listen for the first response; send nothing (SEC-03).
        """
        raise NotImplementedError
