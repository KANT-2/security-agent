from pydantic import BaseModel

from agent.probes import Value
from agent.results import UnknownReason


class CollectedFact(BaseModel):
    """One entry of the fact catalog as the last snapshot of a server has it (CHK-06).

    `value` is None exactly if it was not read, and `missing` then says why (CHK-04). A text value
    comes from the server: show it as text only (SEC-06).
    """

    name: str
    about: str
    root: bool
    octal: bool
    value: Value | None = None
    missing: UnknownReason | None = None
    detail: str = ""
