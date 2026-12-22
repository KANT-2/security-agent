from pydantic import BaseModel


class InUseSummary(BaseModel):
    """One version in the administrators' list of the checks in use (SRV-04)."""

    name: str
    version: int
    # "admin" for one that needs no activation and cannot be turned off.
    author: str
    # The vulnerabilities it is about. It runs only where matching finds one of them (CHK-03).
    advisories: list[str]
    # The servers it is used on.
    servers: list[str]
    # Those of them where the last scans found something by it, without the suppressed ones.
    found_on: list[str]
    # The other servers it is active on, and the newer version used there. It is used there again
    # once that one is turned off.
    replaced: dict[str, int]
