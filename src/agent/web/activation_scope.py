from pydantic import BaseModel


class ActivationScope(BaseModel):
    """One registered server, or all servers if None (SRV-04)."""

    server: str | None = None
