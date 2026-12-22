from pydantic import BaseModel, SecretStr

from agent.servers import ServerError
from agent.web.server_form import ACCOUNT

SHORTEST, LONGEST = 12, 128


class WorkAccountForm(BaseModel):
    """The work account of a server, and the passphrase to lock its new key with (REM-01)."""

    user: str
    passphrase: SecretStr

    def check(self) -> None:
        """Raise ServerError if a field cannot be used."""
        if not ACCOUNT.fullmatch(self.user):
            raise ServerError(
                "Give the name of the work account on the server", code="work_account_invalid"
            )
        passphrase = self.passphrase.get_secret_value()
        if not SHORTEST <= len(passphrase) <= LONGEST or not passphrase.strip():
            raise ServerError(
                f"A passphrase is {SHORTEST} to {LONGEST} characters",
                code="work_passphrase_length",
            )
