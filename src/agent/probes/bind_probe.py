from agent.access import Target
from agent.probes.bind_settings import BindSettings
from agent.probes.fact_spec import FactSpec, Value
from agent.probes.fact_type import FactType
from agent.probes.probe import Probe
from agent.results import UnknownError, UnknownReason

# What the BIND probe reads, and the shape of each.
BIND_KEYS = {"dnssec_validation": FactType.BOOLEAN}

# What the values mean, for whoever writes a check.
BIND_MEANINGS = {
    "dnssec_validation": (
        "a view of BIND takes recursive queries and its settings leave DNSSEC validation on, which"
        " is the default; false if no view does both, as on a server that is only authoritative"
    ),
}


class BindProbe(Probe):
    """Reads the settings of BIND, with named-checkconf and without root (CHK-01)."""

    name = "bind"
    label = "BIND setting"

    async def read(self, target: Target, spec: FactSpec) -> Value:
        """Read what `spec.key` says, one of BIND_KEYS. See BIND_MEANINGS.

        A server without BIND's settings or named-checkconf is unknown, and so is one where the
        account may not read them all (CHK-04). A setting changed since BIND last loaded them is
        read as it is in the file.
        """
        if spec.key not in BIND_KEYS:
            raise UnknownError(spec.name, UnknownReason.COLLECTION_FAILED, "not a BIND setting")
        try:
            return (await BindSettings.read(target.session)).dnssec_validation()
        except UnknownError as error:
            raise UnknownError(spec.name, error.unknown.reason, error.unknown.detail) from None
