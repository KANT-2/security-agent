import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote, urlencode

PERIOD = 30
ISSUER = "vuln-agent"


class Totp:
    """Time-based one-time passwords of an authenticator app (RFC 6238, WEB-01).

    HMAC-SHA1 over 30-second steps, 6 digits: what every authenticator app reads from a QR code.
    A code of the step before or after is also taken, for clocks a little apart.
    """

    def __init__(self, secret: bytes, digits: int = 6) -> None:
        self.secret = secret
        self.digits = digits

    @classmethod
    def generate(cls) -> "Totp":
        """A new secret of 160 bits, as RFC 4226 recommends."""
        return cls(secrets.token_bytes(20))

    @property
    def base32(self) -> str:
        """The secret as authenticator apps take it when typed in."""
        return base64.b32encode(self.secret).decode().rstrip("=")

    def uri(self, login: str) -> str:
        """The otpauth address a QR code holds, naming the agent and the login."""
        label = quote(f"{ISSUER}:{login}")
        query = urlencode({"secret": self.base32, "issuer": ISSUER, "digits": self.digits})
        return f"otpauth://totp/{label}?{query}"

    def code(self, step: int) -> str:
        digest = hmac.new(self.secret, struct.pack(">Q", step), hashlib.sha1).digest()
        offset = digest[-1] & 0x0F
        (number,) = struct.unpack(">I", digest[offset : offset + 4])
        return str((number & 0x7FFFFFFF) % 10**self.digits).zfill(self.digits)

    def step(self, at: float | None = None) -> int:
        return int((time.time() if at is None else at) // PERIOD)

    def matching_step(self, code: str, at: float | None = None) -> int | None:
        """The step whose code this is, within one step of `at`, or None."""
        code = code.replace(" ", "")
        # Digits of other scripts are digits too, but no app makes them.
        if len(code) != self.digits or not (code.isascii() and code.isdigit()):
            return None
        now = self.step(at)
        for step in (now - 1, now, now + 1):
            if hmac.compare_digest(self.code(step), code):
                return step
        return None
