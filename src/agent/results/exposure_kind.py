from enum import StrEnum


class ExposureKind(StrEnum):
    """Whether what a vulnerability is in runs on the server, by the snapshot (#99)."""

    MODULE_LOADED = "module loaded"
    MODULE_NOT_LOADED = "module not loaded"
    MODULE_BLOCKED = "module blocked"
    SERVICE_RUNNING = "service running"
    SERVICE_STOPPED = "service stopped"

    @property
    def in_use(self) -> bool:
        return self in (ExposureKind.MODULE_LOADED, ExposureKind.SERVICE_RUNNING)
