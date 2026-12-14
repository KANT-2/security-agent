from agent.access import Target
from agent.probes.observation import Observation
from agent.probes.probe import Probe


class HttpProbe(Probe):
    name = "http"
    label = "HTTP response"

    async def read(self, target: Target, subject: str) -> Observation:
        """GET a path such as https:443/status, from outside the server.

        Values: status, headers. Private: body. Never follow redirects (CHK-02).
        """
        raise NotImplementedError
