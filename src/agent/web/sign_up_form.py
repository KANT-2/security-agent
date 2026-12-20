from pydantic import BaseModel


class SignUpForm(BaseModel):
    """A new user: a login, a password, and the authenticator app with its first code."""

    login: str
    password: str
    token: str
    code: str
