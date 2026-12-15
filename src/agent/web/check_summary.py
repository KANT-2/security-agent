from pydantic import BaseModel


class CheckSummary(BaseModel):
    name: str
    version: int
    author: str
    activation: str
