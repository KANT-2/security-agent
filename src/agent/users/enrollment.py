from dataclasses import dataclass


@dataclass(frozen=True)
class Enrollment:
    """A new authenticator app secret, shown before it is saved (WEB-01).

    `token` is the secret sealed with the time it was made: the page sends it back with the first
    code. `uri` is what the QR code holds, and `secret` the same for typing in.
    """

    token: str
    uri: str
    secret: str
