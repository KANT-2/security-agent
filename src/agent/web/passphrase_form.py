from pydantic import BaseModel, SecretStr


class PassphraseForm(BaseModel):
    """The passphrase that opens a server's work key (REM-01). It is never kept."""

    passphrase: SecretStr
