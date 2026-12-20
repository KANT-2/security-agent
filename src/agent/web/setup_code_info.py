from pydantic import BaseModel


class SetupCodeInfo(BaseModel):
    """A one-time setup code, shown only this once. The user's earlier code stops working."""

    login: str
    code: str
    hours: int
