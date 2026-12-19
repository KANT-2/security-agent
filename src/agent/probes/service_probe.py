from agent.access import Target, commands
from agent.access.commands import SERVICE_NAME
from agent.probes.fact_spec import FactSpec, Value
from agent.probes.fact_type import FactType
from agent.probes.probe import Probe
from agent.results import UnknownError, UnknownReason

# What the service probe reads, and the shape of each.
SERVICE_STATES = {"exists": FactType.BOOLEAN, "running": FactType.BOOLEAN}

# How `systemctl is-active` says a service runs, or does not. Starting and stopping count as
# running: the service's processes are there.
SYSTEMD_RUNNING = {
    "active": True,
    "reloading": True,
    "refreshing": True,
    "activating": True,
    "deactivating": True,
    "inactive": False,
    "failed": False,
    "maintenance": False,
}

# The exit codes of `rc-service NAME status`: started, and stopped, inactive or crashed.
OPENRC_RUNNING = {"0": True, "3": False, "16": False, "32": False}


class ServiceProbe(Probe):
    name = "service"
    label = "Service state"

    async def read(self, target: Target, spec: FactSpec) -> Value:
        """Read the service named in `spec.subject`. `spec.key` is exists or running.

        For systemd and OpenRC. A service that is not there does not run.
        """
        if spec.key not in SERVICE_STATES:
            raise UnknownError(spec.name, UnknownReason.COLLECTION_FAILED, "not a service state")
        if not SERVICE_NAME.fullmatch(spec.subject):
            raise UnknownError(spec.name, UnknownReason.COLLECTION_FAILED, "not a service name")
        result = await target.session.run(commands.service_status(spec.subject))
        if result.exit_code != 0:
            raise UnknownError(
                spec.name, UnknownReason.COLLECTION_FAILED, "neither systemd nor OpenRC was found"
            )
        exists, running = _state(result.stdout, spec)
        return exists if spec.key == "exists" else running


def _state(output: str, spec: FactSpec) -> tuple[bool, bool]:
    """Whether the service exists and runs, by what the command printed."""
    fields = dict(line.split("\t", 1) for line in output.splitlines() if "\t" in line)
    unclear = UnknownError(
        spec.name, UnknownReason.COLLECTION_FAILED, "the service manager's answer was unclear"
    )
    match fields.get("manager"):
        case "systemd":
            load = fields.get("load", "").removeprefix("LoadState=")
            running = SYSTEMD_RUNNING.get(fields.get("active", ""))
            if not load or running is None:
                raise unclear
            return load != "not-found", running
        case "openrc":
            if fields.get("exists") == "no":
                return False, False
            running = OPENRC_RUNNING.get(fields.get("status", ""))
            if fields.get("exists") != "yes" or running is None:
                raise unclear
            return True, running
    raise unclear
