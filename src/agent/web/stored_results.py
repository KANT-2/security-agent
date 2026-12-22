from datetime import datetime

from pydantic import BaseModel

from agent.results import ServerReport


class StoredResults(BaseModel):
    """What the scans that store their results last knew of a server (#209).

    Both are None if none has judged it since it was registered: nothing is known then (CHK-04).
    """

    judged_at: datetime | None = None
    report: ServerReport | None = None
