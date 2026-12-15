from agent.access import Target
from agent.probes.fact_spec import FactSpec, Value
from agent.probes.probe import Probe


class TcpProbe(Probe):
    name = "tcp"
    label = "TCP port and banner"

    async def read(self, target: Target, spec: FactSpec) -> Value:
        """Read the port in `spec.subject`, from outside the server. `spec.key` is open, product or
        version.

        Only listen for the first response; send nothing (SEC-03). The banner is parsed into product
        and version, and the raw text is dropped (SEC-04).
        """
        raise NotImplementedError
