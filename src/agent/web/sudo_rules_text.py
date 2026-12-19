from pydantic import BaseModel


class SudoRulesText(BaseModel):
    """The sudo rules that let the scan account of a server read as root (SRV-05).

    The administrator reviews them and puts them in `file` with visudo, as root. The agent
    installs nothing (SRV-03).
    """

    server: str
    file: str
    rules: str
