from pydantic import BaseModel


class SetUpForm(BaseModel):
    """A one-time setup code from an administrator, with a new password and authenticator app."""

    login: str
    setup_code: str
    password: str
    token: str
    code: str
