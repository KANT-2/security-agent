from pydantic import BaseModel


class ReplacedVersion(BaseModel):
    """The version in use that a newer one would replace, to compare it with (SRV-04)."""

    version: int
    source: str
    servers: list[str]
