from pydantic import BaseModel


class EnrollmentRequest(BaseModel):
    """The login an authenticator app is added for: its name in the app."""

    login: str
