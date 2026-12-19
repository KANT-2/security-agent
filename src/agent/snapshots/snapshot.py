from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from types import MappingProxyType

from agent.access import OperatingSystem, ServerState
from agent.packages import Inventory
from agent.probes import Value
from agent.results import Unknown


@dataclass(frozen=True)
class Snapshot:
    """What was collected from one server at one time (CHK-06). It holds no file contents.

    `system` is None when the server could not be identified; the reason is in the inventory's
    unknowns. `facts` holds the catalog facts that were read, and `missing` the reason for each one
    that could not be. Both are read-only, so judging one check cannot change what the next sees.
    `state` is the server's clock, boot and package database when collecting began, which later
    tell whether the server may have changed since (CHK-06). It is None if it could not be read.
    """

    server: str
    collected_at: datetime
    system: OperatingSystem | None = None
    inventory: Inventory = field(default_factory=Inventory)
    facts: Mapping[str, Value] = field(default_factory=dict)
    missing: Mapping[str, Unknown] = field(default_factory=dict)
    state: ServerState | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "facts", MappingProxyType(dict(self.facts)))
        object.__setattr__(self, "missing", MappingProxyType(dict(self.missing)))
