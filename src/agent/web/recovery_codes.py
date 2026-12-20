from pydantic import BaseModel


class RecoveryCodes(BaseModel):
    """One-time codes to sign in with instead of the authenticator app. Shown only this once."""

    codes: list[str]
