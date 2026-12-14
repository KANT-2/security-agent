from agent.checks import Check


class ApprovalRequiredError(Exception):
    """An administrator has to approve the server before the model's check may run (SRV-04)."""

    def __init__(self, check: Check, server: str) -> None:
        super().__init__(f"Server {server!r} is not approved for checks written by the model")
        self.check = check
        self.server = server
