from pydantic import BaseModel


class SignInForm(BaseModel):
    """A password and a code: the authenticator app's, or one of the recovery codes (WEB-01)."""

    login: str
    password: str
    code: str
