from agent.access import Target
from agent.probes.fact_spec import FactSpec, Value
from agent.probes.fact_type import FactType
from agent.probes.probe import Probe
from agent.probes.tomcat_settings import TomcatSettings
from agent.results import UnknownError, UnknownReason

# What the Tomcat probe reads, and the shape of each.
TOMCAT_KEYS = {
    "ajp_without_secret": FactType.BOOLEAN,
    "partial_put_writes": FactType.BOOLEAN,
}

# What the values mean, for whoever writes a check.
TOMCAT_MEANINGS = {
    "ajp_without_secret": (
        "a connector of Tomcat takes AJP and names no secret, whatever address it listens on"
    ),
    "partial_put_writes": (
        "the default servlet, or a WebDAV servlet, takes writes (readonly is false) and partial"
        " PUTs, which is the default, by the web.xml that all apps share or in one app"
    ),
}


class TomcatProbe(Probe):
    """Reads what Tomcat uses from its settings files, without root (CHK-01, CHK-06)."""

    name = "tomcat"
    label = "Tomcat setting"

    async def read(self, target: Target, spec: FactSpec) -> Value:
        """Read what `spec.key` says, one of TOMCAT_KEYS. See TOMCAT_MEANINGS.

        The files are read in memory, only this one value is kept, and the files are dropped
        (CHK-06). One connector or app of any Tomcat is enough for `true`, while `false` needs all
        of them to be known (CHK-04). Settings changed since Tomcat started are read as they are
        in the files.
        """
        if spec.key not in TOMCAT_KEYS:
            raise UnknownError(spec.name, UnknownReason.COLLECTION_FAILED, "not a Tomcat setting")
        try:
            answers = [
                answer
                for settings in await TomcatSettings.read(target.session)
                for answer in getattr(settings, spec.key)()
            ]
        except UnknownError as error:
            answers = [error]
        if True in answers:
            return True
        unknown = [answer.unknown for answer in answers if isinstance(answer, UnknownError)]
        if not unknown:
            return False
        # What an administrator can put right is told first.
        denied = [each for each in unknown if each.reason is UnknownReason.PERMISSION_DENIED]
        told = (denied or unknown)[0]
        raise UnknownError(spec.name, told.reason, told.detail)
