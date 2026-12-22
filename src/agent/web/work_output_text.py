from pydantic import BaseModel


class WorkOutputText(BaseModel):
    """What a command printed so far. The beginning is missing if `cut` (REM-01).

    Characters a person cannot see are replaced, as they are for the model, so what the
    administrator checks is what it reads. `most_sent` is how many characters can be sent.
    """

    text: str
    cut: bool
    most_sent: int
