from datetime import datetime

from pydantic import BaseModel

from agent.web.collected_fact import CollectedFact


class CollectedView(BaseModel):
    """What was last collected from a server, for administrators (CHK-06).

    `collected_at` is None if nothing has been, and the rest is then empty. `packages` counts the
    packages found, by where they come from, such as Debian:12 or npm.
    """

    collected_at: datetime | None = None
    system: str | None = None
    kernel: str | None = None
    packages: dict[str, int] = {}
    facts: list[CollectedFact] = []
