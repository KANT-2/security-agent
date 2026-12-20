from dataclasses import dataclass


@dataclass(frozen=True)
class Credential:
    """What a user signs in with now: a password hash and a sealed TOTP secret (WEB-01)."""

    id: int
    user_id: int
    password_hash: str
    otp_secret: bytes
