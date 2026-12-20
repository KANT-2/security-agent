from dataclasses import dataclass

from agent.users.user import User


@dataclass(frozen=True)
class SignedUp:
    """A user whose password and authenticator app were set, with their recovery codes.

    The codes are shown once and kept only as hashes.
    """

    user: User
    recovery_codes: tuple[str, ...]
