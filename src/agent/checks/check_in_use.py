from collections.abc import Mapping
from dataclasses import dataclass, field

from agent.checks.check import Check


@dataclass(frozen=True)
class CheckInUse:
    """A version that is active, and where scheduled verdicts really use it (SRV-04).

    `servers` are those it is used on. `replaced` are the other servers it is active on, each with
    the newer version used there instead: turning that one off brings this one back. A check by an
    administrator needs no activation: it is used on every server and cannot be turned off.
    """

    check: Check
    servers: tuple[str, ...] = ()
    replaced: Mapping[str, int] = field(default_factory=dict)
