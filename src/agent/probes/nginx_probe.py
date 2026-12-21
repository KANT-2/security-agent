from agent.access import Target
from agent.probes.fact_spec import FactSpec, Value
from agent.probes.fact_type import FactType
from agent.probes.nginx_files import NginxFiles
from agent.probes.nginx_settings import NginxSettings
from agent.probes.probe import Probe
from agent.results import UnknownError, UnknownReason

# What the nginx probe reads, and the shape of each.
NGINX_KEYS = {
    "mp4": FactType.BOOLEAN,
    "http2": FactType.BOOLEAN,
    "http2_max_concurrent_streams": FactType.NUMBER,
    "php_unchecked_path_info": FactType.BOOLEAN,
}

# What the values mean, for whoever writes a check.
NGINX_MEANINGS = {
    "mp4": "a location uses the mp4 directive",
    "http2": "a server takes HTTP/2 connections",
    "http2_max_concurrent_streams": (
        "the largest of any server, 128 where the settings say nothing, with HTTP/2 on or off"
    ),
    "php_unchecked_path_info": (
        "a location hands PHP-FPM a PATH_INFO split from the address without looking whether the"
        " file is there"
    ),
}


class NginxProbe(Probe):
    """Reads what nginx uses from its settings files, without root (CHK-01, CHK-06)."""

    name = "nginx"
    label = "nginx setting"

    async def read(self, target: Target, spec: FactSpec) -> Value:
        """Read what `spec.key` says, one of NGINX_KEYS. See NGINX_MEANINGS.

        The files are read in memory, only this one value is kept, and the files are dropped
        (CHK-06). If an included file could not be read, what was found still holds, but nothing
        is said not to be there and no largest number is given (CHK-04). Settings changed since
        nginx last loaded them are read as they are in the files.
        """
        if spec.key not in NGINX_KEYS:
            raise UnknownError(spec.name, UnknownReason.COLLECTION_FAILED, "not an nginx setting")
        try:
            settings = NginxSettings.work_out(await NginxFiles.read(target.session))
        except UnknownError as error:
            raise UnknownError(spec.name, error.unknown.reason, error.unknown.detail) from None
        except ValueError as error:
            # Written here, never text of a file.
            raise UnknownError(spec.name, UnknownReason.COLLECTION_FAILED, str(error)) from None
        except RecursionError:
            detail = "too many blocks inside each other"
            raise UnknownError(spec.name, UnknownReason.COLLECTION_FAILED, detail) from None
        value = getattr(settings, spec.key)
        if value is True or settings.complete:
            return value
        detail = "an included file could not be read"
        raise UnknownError(spec.name, UnknownReason.INCOMPLETE, detail)
