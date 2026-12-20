from pydantic import BaseModel


class ResultChoice(BaseModel):
    """Whether the user receives scheduled scan results in their main conversation (WEB-02)."""

    receive: bool
