from pydantic import BaseModel


class EnrollmentInfo(BaseModel):
    """A new authenticator app secret, not saved yet (WEB-01).

    `qr` is the QR code of its otpauth address, as rows of `1` for dark modules and `0` for light
    ones, without the quiet zone: apps such as Google Authenticator scan it. `secret` is the same
    secret in base32, for typing into an app instead. `token` is the secret sealed by the server:
    send it back with the app's first code within 15 minutes.
    """

    token: str
    secret: str
    qr: list[str]
