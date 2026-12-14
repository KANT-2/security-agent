from agent.access import Target
from agent.probes.observation import Observation
from agent.probes.probe import Probe


class FileProbe(Probe):
    name = "file"
    label = "File attributes and contents"

    async def read(self, target: Target, subject: str) -> Observation:
        """Read a file by path. Values: exists, type, owner, group, mode. Private: content.

        Use target.root only when the scan account has no permission (SRV-05).
        """
        raise NotImplementedError
