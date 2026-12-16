from agent.web.server_form import ServerForm


class ServerRegistration(ServerForm):
    """A server to save, with the host key fingerprint the administrator compared (SRV-02)."""

    fingerprint: str
