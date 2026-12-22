from dataclasses import dataclass

from agent.results.exposure_kind import ExposureKind

# How many modules or services a line names.
MOST_NAMES = 3


@dataclass(frozen=True)
class Exposure:
    """Whether what a vulnerability is in runs on the server, and the modules or services it is in.

    Made by code from the snapshot alone (AGT-03). It says where to look first and changes no
    verdict: the kernel can load a module that is not loaded, and a stopped service can be started
    (#99).
    """

    kind: ExposureKind
    names: tuple[str, ...]

    @property
    def text(self) -> str:
        """Such as "module tipc not loaded", for reports and alerts."""
        what, _, state = self.kind.partition(" ")
        shown = ", ".join(self.names[:MOST_NAMES])
        if len(self.names) > MOST_NAMES:
            shown += f" and {len(self.names) - MOST_NAMES} more"
        return f"{what} {shown} {state}"


def exposure_rank(exposure: Exposure | None) -> int:
    """Where it goes among findings of one severity: in use, not known, not in use."""
    if exposure is None:
        return 1
    return 0 if exposure.kind.in_use else 2
