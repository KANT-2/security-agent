from agent.access import Target
from agent.probes.fact_spec import FactSpec, Value
from agent.probes.probe import Probe


class ServiceProbe(Probe):
    name = "service"
    label = "Service state"

    async def read(self, target: Target, spec: FactSpec) -> Value:
        """Read the service named in `spec.subject`. `spec.key` is exists or running."""
        raise NotImplementedError
