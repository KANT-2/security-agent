from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class AffectedPackage:
    """Where one vulnerability of an event was found: one finding on one server (#63).

    `server` is the registered name, never the address (SEC-04). `version` is the installed
    version and `location` where it was found, such as the folder of a language package.
    `collected_at` is when the snapshot the finding comes from was taken, so that snapshot can
    be found again by its server and time. None of it is sent to the model that classifies
    (AGT-05). The event record keeps all of it. The result message carries the name and the
    version but not the location, which can hold an address: that message may reach the chat
    model (SEC-04).
    """

    advisory_id: str
    server: str
    ecosystem: str
    package: str
    version: str
    location: str | None = None
    collected_at: datetime | None = None
