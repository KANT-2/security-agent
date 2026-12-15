from agent.access import Target
from agent.probes.fact_spec import FactSpec, Value
from agent.probes.probe import Probe


class HttpProbe(Probe):
    name = "http"
    label = "HTTP response"

    async def read(self, target: Target, spec: FactSpec) -> Value:
        """GET `spec.subject`, such as https:443/status, from outside the server.

        `spec.key` is status or the name of a header. The body is never kept. Never follow
        redirects (CHK-02).
        """
        raise NotImplementedError
