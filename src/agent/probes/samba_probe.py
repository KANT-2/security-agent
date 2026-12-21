from agent.access import Target
from agent.probes.fact_spec import FactSpec, Value
from agent.probes.fact_type import FactType
from agent.probes.probe import Probe
from agent.probes.samba_settings import SambaSettings
from agent.results import UnknownError, UnknownReason

# What the Samba probe reads, and the shape of each.
SAMBA_KEYS = {
    "server_schannel": FactType.CHOICE,
    "nt_pipe_support": FactType.BOOLEAN,
    "fruit_default_options": FactType.BOOLEAN,
}
SCHANNEL = ("yes", "no", "auto")

# What the values mean, for whoever writes a check.
SAMBA_MEANINGS = {
    "server_schannel": "the server schannel setting in use, whatever the version's default",
    "nt_pipe_support": "the nt pipe support setting in use",
    "fruit_default_options": (
        "a share uses vfs_fruit with fruit:metadata=netatalk or fruit:resource=file, the defaults"
    ),
}


class SambaProbe(Probe):
    """Reads the settings Samba uses, with testparm and without root (CHK-01)."""

    name = "samba"
    label = "Samba setting"

    async def read(self, target: Target, spec: FactSpec) -> Value:
        """Read what `spec.key` says, one of SAMBA_KEYS. See SAMBA_MEANINGS.

        A server without Samba's settings or testparm is unknown, and so is one that includes
        another file for each client: no one value holds there (CHK-04). A setting changed since
        Samba started is read as it is in the file.
        """
        if spec.key not in SAMBA_KEYS:
            raise UnknownError(spec.name, UnknownReason.COLLECTION_FAILED, "not a Samba setting")
        try:
            settings = await SambaSettings.read(target.session)
            if spec.key == "fruit_default_options":
                return settings.fruit_default_options()
            value = settings.setting(spec.key.replace("_", " "))
        except UnknownError as error:
            raise UnknownError(spec.name, error.unknown.reason, error.unknown.detail) from None
        if spec.key == "server_schannel" and value in SCHANNEL:
            return value
        if spec.key == "nt_pipe_support" and value in ("yes", "no"):
            return value == "yes"
        raise UnknownError(spec.name, UnknownReason.COLLECTION_FAILED, "not a value it can have")
