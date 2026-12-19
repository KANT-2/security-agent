from pydantic import BaseModel


class RootHelperScript(BaseModel):
    """The script that installs the read helper on a server, for the administrator (SRV-05).

    The administrator reviews it and runs it on the server as root: the agent installs nothing.
    """

    server: str
    script: str
