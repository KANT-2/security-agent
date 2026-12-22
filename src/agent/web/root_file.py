from pydantic import BaseModel


class RootFile(BaseModel):
    """A file of the fact catalog a scan could not read without the user's leave (SRV-05)."""

    fact: str
    path: str
