from pydantic import BaseModel


class ServerChoice(BaseModel):
    """One registered server, by its name (SEC-02)."""

    server: str
