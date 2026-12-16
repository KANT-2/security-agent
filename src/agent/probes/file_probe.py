from agent.access import Target
from agent.probes.fact_spec import FactSpec, Value
from agent.probes.probe import Probe


class FileProbe(Probe):
    name = "file"
    label = "File attributes and settings"

    async def read(self, target: Target, spec: FactSpec) -> Value:
        """Read an attribute of the file at `spec.subject`, or one of its settings.

        Without a parser, `spec.key` is one of exists, type, owner, group and mode. With a parser,
        the contents are parsed in memory, only the value of `spec.key` is kept, and the contents
        are dropped (CHK-06). Secret files are never read, only their attributes: refuse contents
        when `spec.secret` or when the path resolved on the server is secret, so a link to a secret
        file is not followed.

        Use target.root only when the spec needs root or the scan account has no permission (SRV-05),
        with RootRequest(target.server.name, spec.name, spec.subject): the user decides on exactly
        that request.
        """
        raise NotImplementedError
